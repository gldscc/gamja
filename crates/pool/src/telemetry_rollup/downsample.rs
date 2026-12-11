//! Incremental dirty-window aggregation and durable pruned-child baseline accounting.

use super::{
    DownsampleReport, RollupBucket, RollupResolution, TelemetryRollupStore, encode_rollup_key,
    storage::KvBatch,
    types::{
        MAX_ENCODED_BUCKET_BYTES, MAX_METRIC_NAME_BYTES, decode_bucket, decode_prefixed_key,
        decode_rollup_key_ref, encode_bucket, encode_prefixed_key, is_expired,
    },
};
use model::{
    Error, Result,
    binary::{seal_blake3_frame, verify_blake3_frame},
};
use std::{collections::BTreeSet, time::Duration};
use volume::{KvGuard, KvOp, Snapshot, budget::WriteCost, fault::is_transient};

/// Durable per-parent accumulators of pruned source children, stored outside
/// `{1m,5m,1h}/` and updated atomically in the same pure-KV commit that
/// deletes expired source rows. Deleted atomically when the parent expires.
pub(super) const PRUNED_5M_PREFIX: &[u8] = b"\x82ops/pruned/5m/";
pub(super) const PRUNED_1H_PREFIX: &[u8] = b"\x82ops/pruned/1h/";

/// Durable dirty-window markers written atomically alongside source mutations
/// and deleted atomically once the target window has been recomputed.
pub(super) const DIRTY_5M_PREFIX: &[u8] = b"\x82ops/dirty/5m/";
pub(super) const DIRTY_1H_PREFIX: &[u8] = b"\x82ops/dirty/1h/";

/// Separately versioned durable cursor for the one-time initial dirty-window
/// backfill over existing v2 `1m` and `5m` rows. Covers both already-retired
/// stores (`rollup_retirement_v2 = Complete`) and partially retired stores
/// whose retirement cursor already passed surviving v2 rows before upgrade.
pub(super) const DIRTY_BACKFILL_KEY: &[u8] = b"\x82ops/rollup_dirty_backfill_v1";
const BACKFILL_COMPLETE_TAG: u8 = u8::MAX;

/// Upper bound on windows aggregated per resolution per `downsample_and_prune`
/// tick so CPU, allocations, and pure-KV commit volume remain bounded
/// regardless of total retained history or replay backlog.
pub(super) const MAX_DOWNSAMPLE_WINDOWS_PER_TICK: usize = 256;
/// Upper bound on existing source rows scanned per tick by the initial
/// dirty-window backfill.
pub(super) const MAX_BACKFILL_ROWS_PER_TICK: usize = MAX_DOWNSAMPLE_WINDOWS_PER_TICK;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DirtyBackfill {
    Scan {
        resolution: RollupResolution,
        after: Option<Vec<u8>>,
    },
    Complete,
}

impl DirtyBackfill {
    fn next_resolution(resolution: RollupResolution) -> Self {
        match resolution {
            RollupResolution::OneMinute => Self::Scan {
                resolution: RollupResolution::FiveMinutes,
                after: None,
            },
            RollupResolution::FiveMinutes | RollupResolution::OneHour => Self::Complete,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        match self {
            Self::Scan { resolution, after } => {
                body.push(resolution.to_wire_tag());
                if let Some(key) = after {
                    body.extend_from_slice(key);
                }
            }
            Self::Complete => body.push(BACKFILL_COMPLETE_TAG),
        }
        seal_blake3_frame(&[], &body)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &[], 1)?;
        let (tag, key) = body
            .split_first()
            .ok_or_else(|| Error::corruption("missing telemetry dirty backfill state"))?;
        if *tag == BACKFILL_COMPLETE_TAG && key.is_empty() {
            return Ok(Self::Complete);
        }
        let resolution = RollupResolution::from_wire_tag(*tag)?;
        if parent_resolution(resolution).is_none() {
            return Err(Error::corruption(
                "invalid telemetry dirty backfill resolution",
            ));
        }
        if key.len() > volume::tree::MAX_KEY_BYTES
            || (!key.is_empty() && !key.starts_with(resolution.prefix()))
        {
            return Err(Error::corruption("invalid telemetry dirty backfill cursor"));
        }
        Ok(Self::Scan {
            resolution,
            after: (!key.is_empty()).then(|| key.to_vec()),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AggregateStats {
    visited_windows: usize,
    visited_source_rows: usize,
    written: usize,
}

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
        visited_source_rows: &mut usize,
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
            *visited_source_rows += 1;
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
    fn stage_historical_base(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
        visited_source_rows: &mut usize,
    ) -> Result<()> {
        let base_key = self.base_key()?;
        if snap.get_with(&base_key, |_| Ok(()))?.is_some() {
            return Ok(());
        }
        let parent_key = self.parent_key();
        let Some(parent_raw) = snap.get_with(&parent_key, |bytes| Ok(bytes.to_vec()))? else {
            return Ok(());
        };
        let mut base = decode_checked_bucket(&parent_raw, self.target, self.start, self.metric)?;
        if let Some(children) = self.read_children_guarded(snap, batch, visited_source_rows)? {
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
        visited_source_rows: &mut usize,
    ) -> Result<bool> {
        let live = self.read_children_guarded(snap, batch, visited_source_rows)?;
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
    fn backfill_page_limit(&self) -> usize {
        let limit = self.store.limits().write_limit();
        let item = rollup_cost(1, 0);
        let overhead = rollup_cost(2, 1);
        volume::tree::MAX_SCAN
            .min(MAX_BACKFILL_ROWS_PER_TICK)
            .min(limit.operations.saturating_sub(overhead.operations) / item.operations)
            .min(limit.bytes.saturating_sub(overhead.bytes) / item.bytes)
            .max(1)
    }

    fn read_dirty_backfill_state(&self, snap: &Snapshot) -> Result<Option<DirtyBackfill>> {
        #[cfg(test)]
        if let Some(err) = self.test_backfill_read_fault.lock().take() {
            return Err(err);
        }
        snap.get_with(DIRTY_BACKFILL_KEY, DirtyBackfill::decode)
    }

    /// Bounded, resumable, one-time initial dirty-window backfill over existing
    /// v2 `1m` and `5m` rows. Uses its own separately versioned durable cursor
    /// (`DIRTY_BACKFILL_KEY`) so stores that already completed v1 retirement
    /// (or whose retirement cursor passed surviving v2 rows before upgrade)
    /// materialize unpropagated `5m` and `1h` parents without waiting for TTL.
    ///
    /// Returns `Ok(None)` on transient store contention/outage so callers can
    /// resume from the durable cursor on the next tick. A completed store needs
    /// only a single point read and returns `Ok(Some(0))`.
    pub(super) fn advance_dirty_backfill(&self) -> Result<Option<usize>> {
        let page_limit = self.backfill_page_limit();
        let mut remaining = MAX_BACKFILL_ROWS_PER_TICK;
        let mut scanned_rows = 0usize;

        while remaining > 0 {
            let snap = match self.store.snapshot() {
                Ok(snap) => snap,
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let current = match self.read_dirty_backfill_state(&snap) {
                Ok(current) => current,
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let (resolution, after) = match &current {
                Some(DirtyBackfill::Complete) => return Ok(Some(scanned_rows)),
                Some(DirtyBackfill::Scan { resolution, after }) => (*resolution, after.as_deref()),
                None => (RollupResolution::OneMinute, None),
            };
            let limit = page_limit.min(remaining);
            let page = match snap.scan_prefix(resolution.prefix(), after, limit) {
                Ok(page) => page,
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let page_len = page.entries.len();
            let mut dirty_parents = BTreeSet::new();
            if let Some(parent) = parent_resolution(resolution) {
                for (key, _) in &page.entries {
                    if let Some((ts, metric)) = decode_rollup_key_ref(resolution, key)
                        && let Some(dirty_key) =
                            encode_dirty_key(parent, parent.align_ts(ts), metric)
                    {
                        dirty_parents.insert(dirty_key);
                    }
                }
            }
            let next = match &page.next_cursor {
                Some(cursor) => DirtyBackfill::Scan {
                    resolution,
                    after: Some(cursor.clone()),
                },
                None => DirtyBackfill::next_resolution(resolution),
            };
            drop(page);
            drop(snap);

            let expected_bytes = current.as_ref().map(DirtyBackfill::encode);
            let guard = match &expected_bytes {
                Some(bytes) => KvGuard::Equal(DIRTY_BACKFILL_KEY, bytes),
                None => KvGuard::Absent(DIRTY_BACKFILL_KEY),
            };
            let next_value = next.encode();
            let mut ops: Vec<_> = dirty_parents
                .iter()
                .map(|dirty_key| KvOp::Put(dirty_key, &[]))
                .collect();
            ops.push(KvOp::Put(DIRTY_BACKFILL_KEY, &next_value));
            let committed = match self
                .store
                .commit_kv_ops_checked(&[guard], &ops, Duration::ZERO)
            {
                Ok(committed) => committed,
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            scanned_rows += page_len;
            remaining = remaining.saturating_sub(page_len.max(1));
            if committed && next == DirtyBackfill::Complete {
                return Ok(Some(scanned_rows));
            }
        }
        Ok(Some(scanned_rows))
    }

    pub(super) fn downsample_and_prune_inner(&self, now_ms: u64) -> Result<DownsampleReport> {
        let mut report = DownsampleReport::default();
        let (flush, format_ready, backfill_scanned) = self.flush_pending_and_retire()?;
        report.flushed_1m = flush.flushed_to_store;
        report.visited_source_rows = backfill_scanned;
        report.spilled_to_ring = flush.spilled_to_ring;
        report.dropped_indeterminate = flush.dropped_indeterminate;
        report.corrupt_ring_envelopes = flush.corrupt_ring_envelopes;

        if !format_ready || self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        let Some(stats_5m) = self.aggregate_dirty_windows(
            RollupResolution::OneMinute,
            RollupResolution::FiveMinutes,
            now_ms,
        )?
        else {
            return Ok(report);
        };
        report.visited_5m_windows = stats_5m.visited_windows;
        report.visited_source_rows += stats_5m.visited_source_rows;
        report.written_5m = stats_5m.written;

        let Some(stats_1h) = self.aggregate_dirty_windows(
            RollupResolution::FiveMinutes,
            RollupResolution::OneHour,
            now_ms,
        )?
        else {
            return Ok(report);
        };
        report.visited_1h_windows = stats_1h.visited_windows;
        report.visited_source_rows += stats_1h.visited_source_rows;
        report.written_1h = stats_1h.written;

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
        self.stage_historical_bases_counted(source, windows, &mut 0)
    }

    fn stage_historical_bases_counted<'a>(
        &self,
        source: RollupResolution,
        windows: impl IntoIterator<Item = (u64, &'a str)>,
        visited_source_rows: &mut usize,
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
                    window.stage_historical_base(snap, &mut batch, visited_source_rows)?;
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
    ) -> Result<Option<AggregateStats>> {
        let Some(prefix) = dirty_prefix(target) else {
            return Ok(Some(AggregateStats::default()));
        };
        let batch_limit =
            self.rollup_batch_limit(recompute_cost(source, target), WriteCost::default());
        let mut stats = AggregateStats::default();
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
                Ok(page_stats) => {
                    stats.visited_windows += page_stats.visited_windows;
                    stats.visited_source_rows += page_stats.visited_source_rows;
                    stats.written += page_stats.written;
                }
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            }
            remaining = remaining.saturating_sub(page_len);
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
        Ok(Some(stats))
    }

    fn recompute_dirty_page(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        now_ms: u64,
        live_targets: &[(u64, &str, &[u8])],
        expired_keys: &[&[u8]],
    ) -> Result<AggregateStats> {
        if live_targets.is_empty() {
            if !expired_keys.is_empty() {
                let mut batch = KvBatch::default();
                for key in expired_keys {
                    batch.delete((*key).to_vec());
                }
                let _ = self.commit_kv_batch(&batch)?;
            }
            return Ok(AggregateStats::default());
        }
        let mut visited_source_rows = 0usize;
        self.stage_historical_bases_counted(
            source,
            live_targets.iter().map(|(ts, metric, _)| (*ts, *metric)),
            &mut visited_source_rows,
        )?;
        self.stage_historical_bases_counted(
            target,
            live_targets.iter().map(|(ts, metric, _)| (*ts, *metric)),
            &mut visited_source_rows,
        )?;
        let mut visited_windows = 0usize;
        let written = self.run_kv_cas(|snap| {
            let mut batch = KvBatch::default();
            let mut checked_upper = BTreeSet::new();
            let mut dirty_upper = BTreeSet::new();
            let mut count = 0usize;
            for &(target_ts, metric, dirty_key) in live_targets {
                visited_windows += 1;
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
                    &mut visited_source_rows,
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
        })?;
        Ok(AggregateStats {
            visited_windows,
            visited_source_rows,
            written,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Pool, TelemetryRingBuffer, TelemetrySample,
        telemetry_rollup::{
            retirement::{RETIREMENT_KEY, Retirement},
            types::{encode_bucket, version_one_frame_for_test},
        },
    };
    use model::binary::{Magic, contract::assert_codec_contract};
    use std::sync::Arc;

    fn read_backfill(rollups: &TelemetryRollupStore) -> Result<Option<DirtyBackfill>> {
        rollups
            .store()
            .snapshot()?
            .get_with(DIRTY_BACKFILL_KEY, DirtyBackfill::decode)
    }

    #[test]
    fn dirty_backfill_state_codec_contract() {
        for state in [
            DirtyBackfill::Scan {
                resolution: RollupResolution::OneMinute,
                after: None,
            },
            DirtyBackfill::Scan {
                resolution: RollupResolution::FiveMinutes,
                after: Some(encode_rollup_key(RollupResolution::FiveMinutes, 0, "m")),
            },
            DirtyBackfill::Complete,
        ] {
            assert_codec_contract(&state, |s| Ok(s.encode()), DirtyBackfill::decode);
        }
        assert!(
            DirtyBackfill::decode(&seal_blake3_frame(&[], &[BACKFILL_COMPLETE_TAG, 0])).is_err()
        );
        assert!(
            DirtyBackfill::decode(&seal_blake3_frame(
                &[],
                &[RollupResolution::OneHour.to_wire_tag()]
            ))
            .is_err()
        );
        assert!(DirtyBackfill::decode(&seal_blake3_frame(&[], &[0, b'x'])).is_err());
    }

    #[test]
    fn completed_old_v2_store_backfills_unpropagated_1m_and_5m_rows_without_new_samples()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("upgraded-v2.img");
        let ring_dir = dir.path().join("ring");
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();

        // Simulate an already-retired v2 store (`rollup_retirement_v2 = Complete`,
        // no `rollup_dirty_backfill_v1`, no `dirty/` markers) with:
        // 1) an unpropagated 1m row ("m_1m") whose 5m & 1h parents were never materialized;
        // 2) an unpropagated 5m row ("m_5m_new") whose 1h parent was never materialized;
        // 3) a 5m row ("m_5m_stale") whose 1h parent exists with an older stale summary
        //    (pre-upgrade crash between 5m write and 1h write).
        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let store = pool.raw_store();
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(Arc::clone(&store), ring);
            // Complete retirement first, then delete the backfill marker to simulate
            // a store created by the prior release before dirty-window markers existed.
            assert!(rollups.ensure_current_bucket_format()?);
            assert!(
                store
                    .snapshot()?
                    .get_with(RETIREMENT_KEY, |_| Ok(()))?
                    .is_some()
            );

            let b_1m =
                RollupBucket::from_sample(minute, &TelemetrySample::point("m_1m", start, 42));
            let b_5m_new =
                RollupBucket::from_sample(five, &TelemetrySample::point("m_5m_new", start, 77));
            let b_5m_stale_slot0 =
                RollupBucket::from_sample(five, &TelemetrySample::point("m_5m_stale", start, 10));
            let b_5m_stale_slot1 = RollupBucket::from_sample(
                five,
                &TelemetrySample::point("m_5m_stale", start + five.bucket_ms(), 30),
            );
            let stale_1h =
                RollupBucket::from_sample(hour, &TelemetrySample::point("m_5m_stale", start, 10));
            let empty_1h_base = Window {
                source: five,
                target: hour,
                start,
                metric: "m_5m_stale",
            }
            .empty_base();

            store.transaction(|tx| {
                tx.put(
                    &encode_rollup_key(minute, start, "m_1m"),
                    &encode_bucket(&b_1m)?,
                )?;
                tx.put(
                    &encode_rollup_key(five, start, "m_5m_new"),
                    &encode_bucket(&b_5m_new)?,
                )?;
                tx.put(
                    &encode_rollup_key(five, start, "m_5m_stale"),
                    &encode_bucket(&b_5m_stale_slot0)?,
                )?;
                tx.put(
                    &encode_rollup_key(five, start + five.bucket_ms(), "m_5m_stale"),
                    &encode_bucket(&b_5m_stale_slot1)?,
                )?;
                tx.put(
                    &encode_rollup_key(hour, start, "m_5m_stale"),
                    &encode_bucket(&stale_1h)?,
                )?;
                tx.put(
                    &encode_pruned_key(hour, start, "m_5m_stale").unwrap(),
                    &encode_bucket(&empty_1h_base)?,
                )?;
                tx.delete(DIRTY_BACKFILL_KEY)?;
                Ok(())
            })?;
            assert_eq!(read_backfill(&rollups)?, None);
        }

        // Reopen and tick well BEFORE any TTL, with ZERO new samples.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            let report = rollups.downsample_and_prune(start + 2 * five.bucket_ms())?;
            assert_eq!(read_backfill(&rollups)?, Some(DirtyBackfill::Complete));
            assert_eq!(report.flushed_1m, 0);
            assert_eq!(report.pruned_1m, 0);
            assert_eq!(report.pruned_5m, 0);
            assert_eq!(report.written_5m, 1);
            assert_eq!(report.written_1h, 3);

            // All three metrics now have exact 5m / 1h summaries without waiting for TTL.
            let m1_5m = rollups.query(five, Some("m_1m"), start, start, 2)?;
            assert_eq!(m1_5m.len(), 1);
            assert_eq!((m1_5m[0].count, m1_5m[0].sum), (1, 42));
            let m1_1h = rollups.query(hour, Some("m_1m"), start, start, 2)?;
            assert_eq!(m1_1h.len(), 1);
            assert_eq!((m1_1h[0].count, m1_1h[0].sum), (1, 42));

            let m5_1h = rollups.query(hour, Some("m_5m_new"), start, start, 2)?;
            assert_eq!(m5_1h.len(), 1);
            assert_eq!((m5_1h[0].count, m5_1h[0].sum), (1, 77));

            let stale_1h = rollups.query(hour, Some("m_5m_stale"), start, start, 2)?;
            assert_eq!(stale_1h.len(), 1);
            assert_eq!(
                (
                    stale_1h[0].count,
                    stale_1h[0].sum,
                    stale_1h[0].min,
                    stale_1h[0].max
                ),
                (2, 40, 10, 30)
            );

            // Subsequent tick is O(1): zero visited windows, zero visited source rows, zero writes.
            let idle = rollups.downsample_and_prune(start + 3 * five.bucket_ms())?;
            assert_eq!(
                (
                    idle.visited_5m_windows,
                    idle.visited_1h_windows,
                    idle.visited_source_rows,
                    idle.written_5m,
                    idle.written_1h,
                ),
                (0, 0, 0, 0, 0)
            );
        }
        Ok(())
    }

    #[test]
    fn partially_retired_and_large_upgraded_store_backfills_bounded_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("partial-backfill.img");
        let ring_dir = dir.path().join("ring");
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let total = MAX_BACKFILL_ROWS_PER_TICK + 30;

        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let store = pool.raw_store();
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(Arc::clone(&store), ring);
            assert!(rollups.ensure_current_bucket_format()?);

            // Seed > MAX_BACKFILL_ROWS_PER_TICK unpropagated 1m v2 rows with no dirty markers
            // and no backfill cursor, plus a non-bucket key under `1m/`.
            for chunk_start in (0..total).step_by(32) {
                store.transaction(|tx| {
                    for idx in chunk_start..(chunk_start + 32).min(total) {
                        let metric = format!("up-{idx:04}");
                        let bucket = RollupBucket::from_sample(
                            minute,
                            &TelemetrySample::point(&metric, start, idx as u64 + 1),
                        );
                        tx.put(
                            &encode_rollup_key(minute, start, &metric),
                            &encode_bucket(&bucket)?,
                        )?;
                    }
                    Ok(())
                })?;
            }
            store.transaction(|tx| {
                tx.put(b"\x82ops/1m/unrelated-keep", b"keep")?;
                tx.delete(DIRTY_BACKFILL_KEY)?;
                Ok(())
            })?;
        }

        // First tick processes at most MAX_BACKFILL_ROWS_PER_TICK rows and persists a durable cursor.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            let first = rollups.downsample_and_prune(start + five.bucket_ms())?;
            assert_eq!(first.written_5m, MAX_BACKFILL_ROWS_PER_TICK);
            assert_eq!(first.written_1h, MAX_BACKFILL_ROWS_PER_TICK);
            assert!(matches!(
                read_backfill(&rollups)?,
                Some(DirtyBackfill::Scan {
                    resolution: RollupResolution::OneMinute,
                    after: Some(_),
                })
            ));
        }

        // Reopen and finish remaining backfill ticks until Complete; unrelated key stays intact.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            let mut total_written_5m = MAX_BACKFILL_ROWS_PER_TICK;
            let mut total_written_1h = MAX_BACKFILL_ROWS_PER_TICK;
            for _ in 0..8 {
                let report = rollups.downsample_and_prune(start + five.bucket_ms())?;
                total_written_5m += report.written_5m;
                total_written_1h += report.written_1h;
                if read_backfill(&rollups)? == Some(DirtyBackfill::Complete) {
                    break;
                }
            }
            assert_eq!(read_backfill(&rollups)?, Some(DirtyBackfill::Complete));
            assert_eq!(total_written_5m, total);
            assert_eq!(total_written_1h, total);

            let snap = rollups.store().snapshot()?;
            assert_eq!(
                snap.get_with(b"\x82ops/1m/unrelated-keep", |b| Ok(b.to_vec()))?,
                Some(b"keep".to_vec())
            );
            for prefix in [DIRTY_5M_PREFIX, DIRTY_1H_PREFIX] {
                assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn partially_retired_store_whose_cursor_passed_surviving_v2_rows_still_backfills_them()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("partial-retire-backfill.img");
        let ring_dir = dir.path().join("ring");
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();

        // Simulate a partially retired store whose `rollup_retirement_v2` cursor
        // ALREADY moved past surviving v2 rows ("a_before_cursor" in 1m and
        // "a_5m_before_cursor" in 5m) before this upgrade, while an obsolete v1
        // row ("z_obsolete") still sits behind the retirement cursor.
        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let store = pool.raw_store();
            let b_1m = RollupBucket::from_sample(
                minute,
                &TelemetrySample::point("a_before_cursor", start, 19),
            );
            let b_5m = RollupBucket::from_sample(
                five,
                &TelemetrySample::point("a_5m_before_cursor", start, 53),
            );
            let b_v1 = RollupBucket::from_sample(
                minute,
                &TelemetrySample::point("z_obsolete", start, 999),
            );
            let v1_bytes = version_one_frame_for_test(
                &encode_bucket(&b_v1)?,
                &Magic::PoolTelemetryRollupBucket.as_4(),
            )?;
            let cursor_after_surviving = encode_rollup_key(minute, start, "a_before_cursor");
            let partial_retirement = Retirement::Scan {
                resolution: minute,
                after: Some(cursor_after_surviving),
            };
            store.transaction(|tx| {
                tx.put(
                    &encode_rollup_key(minute, start, "a_before_cursor"),
                    &encode_bucket(&b_1m)?,
                )?;
                tx.put(
                    &encode_rollup_key(five, start, "a_5m_before_cursor"),
                    &encode_bucket(&b_5m)?,
                )?;
                tx.put(&encode_rollup_key(minute, start, "z_obsolete"), &v1_bytes)?;
                tx.put(RETIREMENT_KEY, &partial_retirement.encode())?;
                Ok(())
            })?;
        }

        // Reopen and tick before TTL with zero new samples: retirement deletes
        // `z_obsolete` and completes, then the separately versioned dirty backfill
        // scans from the start of 1m/ and 5m/ so both passed v2 rows propagate.
        let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        let report = rollups.downsample_and_prune(start + five.bucket_ms())?;
        assert_eq!(read_backfill(&rollups)?, Some(DirtyBackfill::Complete));
        assert_eq!(
            (report.flushed_1m, report.written_5m, report.written_1h),
            (0, 1, 2)
        );

        assert!(
            rollups
                .query(minute, Some("z_obsolete"), start, start, 2)?
                .is_empty()
        );
        let row_5m = rollups.query(five, Some("a_before_cursor"), start, start, 2)?;
        assert_eq!(row_5m.len(), 1);
        assert_eq!((row_5m[0].count, row_5m[0].sum), (1, 19));
        let row_1h_from_1m = rollups.query(hour, Some("a_before_cursor"), start, start, 2)?;
        assert_eq!(row_1h_from_1m.len(), 1);
        assert_eq!((row_1h_from_1m[0].count, row_1h_from_1m[0].sum), (1, 19));
        let row_1h_from_5m = rollups.query(hour, Some("a_5m_before_cursor"), start, start, 2)?;
        assert_eq!(row_1h_from_5m.len(), 1);
        assert_eq!((row_1h_from_5m[0].count, row_1h_from_5m[0].sum), (1, 53));
        Ok(())
    }
}
