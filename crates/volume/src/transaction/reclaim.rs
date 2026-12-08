use std::{
    collections::{BTreeMap, btree_map},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use super::{Store, fenced, reserve_working};
use crate::{
    Error, Result,
    device::{Group, OnlineReclaimStats, SegmentRef, SnapshotReader},
};

/// Maximum number of eligible `pending_free` segment entries staged into one online reclamation
/// batch. Bounds peak scratch memory in [`Store::reclaim_eligible_segments`] and
/// [`Group::reclaim_closed_segments_online`] regardless of total pending-free queue depth.
pub const MAX_RECLAIM_BATCH_SEGMENTS: usize = 1024;

/// Epoch-deferred closed-segment retirement queue indexed by both physical segment order and
/// retirement generation histogram so pinned-reader eligibility checks are O(1) instead of
/// rescanning the full queue on every batch.
#[derive(Default)]
pub(crate) struct PendingFreeQueue {
    entries: BTreeMap<SegmentRef, u64>,
    gen_counts: BTreeMap<u64, usize>,
}

impl PendingFreeQueue {
    pub(crate) fn insert(&mut self, seg: SegmentRef, retired_at_gen: u64) -> bool {
        match self.entries.entry(seg) {
            btree_map::Entry::Vacant(slot) => {
                slot.insert(retired_at_gen);
                *self.gen_counts.entry(retired_at_gen).or_insert(0) += 1;
                true
            }
            btree_map::Entry::Occupied(mut slot) => {
                let old_gen = *slot.get();
                if retired_at_gen < old_gen {
                    *slot.get_mut() = retired_at_gen;
                    self.decrement_gen(old_gen);
                    *self.gen_counts.entry(retired_at_gen).or_insert(0) += 1;
                }
                false
            }
        }
    }

    pub(crate) fn remove(&mut self, seg: &SegmentRef) -> bool {
        let Some(old_gen) = self.entries.remove(seg) else {
            return false;
        };
        self.decrement_gen(old_gen);
        true
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.gen_counts.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn min_retired_at(&self) -> u64 {
        self.gen_counts.keys().next().copied().unwrap_or(0)
    }

    pub(crate) fn count_eligible(&self, min_reader: Option<u64>) -> (usize, u64) {
        match min_reader {
            None => (self.entries.len(), 0),
            Some(g) => {
                let mut eligible = 0usize;
                let mut steps = 0u64;
                for (_, &count) in self.gen_counts.range(..g) {
                    eligible = eligible.saturating_add(count);
                    steps = steps.saturating_add(1);
                }
                (eligible, steps)
            }
        }
    }

    pub(crate) fn iter(&self) -> btree_map::Iter<'_, SegmentRef, u64> {
        self.entries.iter()
    }

    fn decrement_gen(&mut self, retired_at_gen: u64) {
        if let btree_map::Entry::Occupied(mut slot) = self.gen_counts.entry(retired_at_gen) {
            if *slot.get() <= 1 {
                slot.remove();
            } else {
                *slot.get_mut() -= 1;
            }
        }
    }
}

impl Store {
    /// Enqueue verified unreachable closed physical segments into the epoch-deferred `pending_free`
    /// queue at `retired_at_gen`. Active write cursors are conservatively excluded.
    ///
    /// Segments remain un-freed until [`Self::reclaim_eligible_segments`] observes
    /// `min_active_reader_gen > retired_at_gen` (or no active un-revoked readers hold `<= retired_at_gen`).
    pub fn retire_closed_segments(
        &self,
        segments: &[SegmentRef],
        retired_at_gen: u64,
    ) -> Result<usize> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if retired_at_gen == 0 {
            return Err(Error::InvalidArgument(
                "retired_at_gen must be nonzero".into(),
            ));
        }
        if segments.is_empty() {
            return Ok(0);
        }
        let active_cursors = self
            .inner
            .reads
            .published
            .load()
            .as_ref()
            .map(|view| SnapshotReader::active_cursor_segments(&view.reader))
            .unwrap_or_default();

        let mut queue = self.inner.lock_pending_free()?;
        let mut newly_queued = 0usize;
        for &seg in segments {
            if seg.generation == 0 || seg.generation > retired_at_gen {
                continue;
            }
            if active_cursors
                .iter()
                .any(|c| c.device == seg.device && c.segment == seg.segment)
            {
                continue;
            }
            if queue.insert(seg, retired_at_gen) {
                newly_queued += 1;
            }
        }
        self.inner
            .reclaim
            .pending_free_count
            .store(queue.len() as u64, Ordering::Release);
        self.inner
            .reclaim
            .min_retired_at
            .store(queue.min_retired_at(), Ordering::Release);
        Ok(newly_queued)
    }

    /// Release epoch-eligible `pending_free` segments into the on-disk free-segment bank via
    /// the 3-bank atomic swap without draining concurrent readers or writers.
    pub fn reclaim_eligible_segments(&self) -> Result<OnlineReclaimStats> {
        self.reclaim_eligible_segments_wait(Duration::from_secs(2))
    }

    /// Bounded-wait variant of [`Self::reclaim_eligible_segments`].
    pub fn reclaim_eligible_segments_wait(&self, timeout: Duration) -> Result<OnlineReclaimStats> {
        self.reclaim_eligible_segments_with(timeout, MAX_RECLAIM_BATCH_SEGMENTS, |group, batch| {
            group.reclaim_closed_segments_online(batch)
        })
    }

    fn collect_eligible_batch(
        &self,
        min_reader: Option<u64>,
        active_cursors: &[SegmentRef],
        batch_limit: usize,
        batch: &mut Vec<SegmentRef>,
    ) -> Result<(u64, bool)> {
        batch.clear();
        let mut max_batch_retired = 0u64;
        let mut has_more = false;
        let queue = self.inner.lock_pending_free()?;
        if batch.capacity() == 0 && !queue.is_empty() {
            batch.reserve_exact(queue.len().min(batch_limit));
        }
        // `pending_free` is a `BTreeMap<SegmentRef, u64>` ordered by `(device, segment, generation)`,
        // so streaming into `batch` preserves `(device, segment)` order for the 1-page bitmap cache
        // without copying or sorting the full queue.
        for (&seg, &retired_at) in queue.iter() {
            #[cfg(test)]
            self.inner
                .reclaim
                .eligibility_scan_steps
                .fetch_add(1, Ordering::Relaxed);
            if min_reader.is_some_and(|g| g <= retired_at) {
                continue;
            }
            if active_cursors
                .iter()
                .any(|c| c.device == seg.device && c.segment == seg.segment)
            {
                continue;
            }
            if batch.len() >= batch_limit {
                has_more = true;
                break;
            }
            batch.push(seg);
            max_batch_retired = max_batch_retired.max(retired_at);
        }
        Ok((max_batch_retired, has_more))
    }

    fn reclaim_eligible_segments_with<F>(
        &self,
        timeout: Duration,
        max_batch_segments: usize,
        mut reclaim_batch: F,
    ) -> Result<OnlineReclaimStats>
    where
        F: FnMut(&mut Group, &mut [SegmentRef]) -> Result<OnlineReclaimStats>,
    {
        if self.is_fenced() {
            return Err(fenced());
        }
        if self
            .inner
            .reclaim
            .pending_free_count
            .load(Ordering::Acquire)
            == 0
        {
            return Ok(OnlineReclaimStats::default());
        }

        // Lock-free O(1) pre-check: when an active reader pins at or below the minimum
        // `retired_at` generation in `pending_free`, zero entries can be eligible, so avoid
        // locking or scanning the queue at all.
        let min_reader = self.min_active_reader_gen_checked()?;
        let min_retired_at = self.inner.reclaim.min_retired_at.load(Ordering::Acquire);
        if min_retired_at == 0 || min_reader.is_some_and(|g| g <= min_retired_at) {
            return Ok(OnlineReclaimStats::default());
        }

        // Fast pre-check before taking writer admission: snapshot the starting eligible backlog
        // via the generation histogram so concurrent retirements cannot keep this sweep looping
        // beyond its initial queue and pinned queues never trigger full queue scans.
        let starting_eligible = {
            let queue = self.inner.lock_pending_free()?;
            let (eligible, steps) = queue.count_eligible(min_reader);
            #[cfg(test)]
            if steps > 0 {
                self.inner
                    .reclaim
                    .eligibility_scan_steps
                    .fetch_add(steps, Ordering::Relaxed);
            }
            #[cfg(not(test))]
            let _ = steps;
            eligible
        };
        if starting_eligible == 0 {
            return Ok(OnlineReclaimStats::default());
        }

        let batch_limit = max_batch_segments.max(1);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::InvalidArgument("reclaim timeout overflow".into()))?;
        let mut remaining_budget = starting_eligible;
        let mut batches_completed = 0usize;
        let mut total = OnlineReclaimStats::default();
        let mut batch: Vec<SegmentRef> = Vec::new();

        while remaining_budget > 0 {
            let remaining_wait = if batches_completed == 0 {
                timeout
            } else {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                left
            };

            // Acquire and release the writer permit and group lock per batch so waiting
            // foreground writers in `CommitQueue` can make progress between bank rewrites.
            let _permit = match self.wait_writer_permit(remaining_wait) {
                Ok(permit) => permit,
                Err(error)
                    if batches_completed > 0
                        && !self.is_fenced()
                        && matches!(error, Error::ResourceExhausted(_)) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            let _working = reserve_working(&self.inner)?;
            let mut group = self.inner.lock_group()?;
            if group.is_fenced() {
                self.inner.fenced.store(true, Ordering::Release);
                return Err(fenced());
            }

            let pre_min_reader = self.min_active_reader_gen_checked()?;
            if pre_min_reader.is_some_and(|g| g < group.last_bank_swap_gen()) {
                break;
            }

            let active_cursors = group.active_cursor_segments();
            let this_batch_limit = batch_limit.min(remaining_budget);
            let (max_batch_retired, mut has_more) = self.collect_eligible_batch(
                pre_min_reader,
                &active_cursors,
                this_batch_limit,
                &mut batch,
            )?;
            if batch.is_empty() {
                break;
            }

            // Ensure both recovery root slots reference the active bank and generations >=
            // max_batch_retired, and advance `published` strictly past `max_batch_retired`
            // BEFORE the final reader check so no new reader can obtain `<= max_batch_retired`
            // after this point.
            if group.needs_pre_reclaim_commit(max_batch_retired) {
                let root = group.root();
                let commit = group.commit(root);
                self.inner.finish_online_commit(&group, commit, None)?;

                let post_min_reader = self.min_active_reader_gen_checked()?;
                if post_min_reader.is_some_and(|g| g < group.last_bank_swap_gen()) {
                    break;
                }
                if post_min_reader.is_some_and(|g| g <= max_batch_retired) {
                    let (_, refilled_has_more) = self.collect_eligible_batch(
                        post_min_reader,
                        &active_cursors,
                        this_batch_limit,
                        &mut batch,
                    )?;
                    has_more = refilled_has_more;
                    if batch.is_empty() {
                        break;
                    }
                }
            }

            match reclaim_batch(&mut group, &mut batch) {
                Ok(stats) => {
                    if stats.reclaimed_segments > 0 {
                        self.inner.finish_online_commit(&group, Ok(()), None)?;
                        if let Ok(free) = group.pending_free_segments() {
                            self.inner
                                .reclaim
                                .last_pending_free_segments
                                .store(free, Ordering::Relaxed);
                        }
                        total.reclaimed_segments = total
                            .reclaimed_segments
                            .saturating_add(stats.reclaimed_segments);
                        total.reclaimed_bytes =
                            total.reclaimed_bytes.saturating_add(stats.reclaimed_bytes);
                        total.generation = stats.generation;
                    }
                }
                Err(error) => {
                    if group.is_fenced() {
                        self.inner.fenced.store(true, Ordering::Release);
                    }
                    return Err(error);
                }
            }

            {
                let mut queue = self.inner.lock_pending_free()?;
                for &seg in &batch {
                    queue.remove(&seg);
                }
                self.inner
                    .reclaim
                    .pending_free_count
                    .store(queue.len() as u64, Ordering::Release);
                self.inner
                    .reclaim
                    .min_retired_at
                    .store(queue.min_retired_at(), Ordering::Release);
            }

            remaining_budget = remaining_budget.saturating_sub(batch.len());
            batches_completed += 1;

            if !has_more {
                break;
            }
        }

        Ok(total)
    }

    /// Close active payload append cursors online (0ms reader pause) so partially written segments
    /// become closed and eligible for background compaction/reclamation.
    pub fn seal_active_data_segments(&self) -> Result<u64> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let _permit = self.wait_writer_permit(Duration::from_secs(2))?;
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        if group.is_fenced() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        if !group.seal_active_data_segments()? {
            return Ok(group.generation());
        }
        let root = group.root();
        let result = group.commit(root);
        self.inner.finish_online_commit(&group, result, None)
    }

    /// Segments currently queued in the epoch-deferred `pending_free` buffer awaiting reader release.
    pub fn queued_pending_free_segments(&self) -> u64 {
        self.inner
            .reclaim
            .pending_free_count
            .load(Ordering::Acquire)
    }

    /// Previously allocated segments already marked reusable in the active on-disk free-segment bank.
    pub fn reusable_free_segments(&self) -> u64 {
        if let Some(view) = self.inner.reads.published.load().as_ref()
            && let Ok(count) = view.reader.pending_free_segments()
        {
            self.inner
                .reclaim
                .last_pending_free_segments
                .store(count, Ordering::Relaxed);
            return count;
        }
        self.inner
            .reclaim
            .last_pending_free_segments
            .load(Ordering::Relaxed)
    }

    /// Count of segments awaiting reclamation (`pending_free` epoch queue) plus segments marked
    /// reusable in the on-disk free bank, without taking the writer lock.
    pub fn pending_free_segments(&self) -> u64 {
        self.reusable_free_segments()
            .saturating_add(self.queued_pending_free_segments())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SEGMENT_BYTES,
        budget::Limits,
        test_support::{create_store, open_store},
    };

    fn allocate_closed_segments(store: &Store, count: usize) -> Result<Vec<SegmentRef>> {
        let mut refs = Vec::with_capacity(count);
        for i in 0..count {
            let mut seg = None;
            let payload = [(i % 251) as u8; 64];
            store.transaction(|tx| {
                let addr = tx.append_bytes(&payload)?;
                seg = Some(SegmentRef::from_address(addr));
                tx.put(b"sentinel", &payload)
            })?;
            store.seal_active_data_segments()?;
            refs.push(seg.expect("append_bytes must yield a segment reference"));
        }
        Ok(refs)
    }

    #[test]
    fn bounded_reclaim_drains_large_queue_in_ordered_bounded_batches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
        let store = create_store(
            dir.path(),
            "bounded-reclaim.img",
            16 * 1024 * 1024 * 1024,
            limits.clone(),
        );

        let eligible_refs = allocate_closed_segments(&store, 12)?;
        let eligible_retire_gen = store.generation()?;
        assert_eq!(
            store.retire_closed_segments(&eligible_refs, eligible_retire_gen)?,
            12
        );

        // Stale-generation ref for an existing segment: generation verification must skip freeing
        // it while still draining the stale queue entry without blocking valid refs.
        let stale_ref = SegmentRef {
            generation: eligible_refs[0].generation.saturating_sub(1).max(1),
            ..eligible_refs[0]
        };
        if stale_ref.generation != eligible_refs[0].generation {
            assert_eq!(
                store.retire_closed_segments(&[stale_ref], eligible_retire_gen)?,
                1
            );
        }

        // Advance generation and pin a snapshot so segments retired at a newer epoch stay deferred.
        store.transaction(|tx| tx.put(b"pinned", b"v1"))?;
        let held_pin = store.snapshot()?;
        let newer_refs = allocate_closed_segments(&store, 2)?;
        let newer_retire_gen = store.generation()?;
        assert!(newer_retire_gen > held_pin.generation());
        assert_eq!(
            store.retire_closed_segments(&newer_refs, newer_retire_gen)?,
            2
        );

        // Advance past `eligible_retire_gen` and run with a small batch cap (4).
        let expected_eligible = if stale_ref.generation != eligible_refs[0].generation {
            13usize
        } else {
            12usize
        };
        let mut batch_sizes = Vec::new();
        let stats =
            store.reclaim_eligible_segments_with(Duration::from_secs(2), 4, |group, batch| {
                assert!(
                    !batch.is_empty() && batch.len() <= 4,
                    "batch length {} must be in 1..=4",
                    batch.len()
                );
                assert!(
                    batch.is_sorted_by_key(|seg| (seg.device, seg.segment)),
                    "batch must preserve (device, segment) ordering"
                );
                batch_sizes.push(batch.len());
                group.reclaim_closed_segments_online(batch)
            })?;

        // Notice `held_pin` was opened BEFORE Batch 1's bank swap, so after Batch 1 swaps banks
        // `held_pin.generation() < last_bank_swap_gen` and the sweep must stop safely after 1 batch!
        assert_eq!(batch_sizes, vec![4]);
        assert!(stats.reclaimed_segments >= 3 && stats.reclaimed_segments <= 4);
        assert_eq!(
            store.queued_pending_free_segments(),
            (expected_eligible + 2 - 4) as u64
        );

        // Drop `held_pin` so all remaining eligible and newer-epoch entries can drain in batches of 4.
        drop(held_pin);
        let mut drain_batch_sizes = Vec::new();
        let drain_stats =
            store.reclaim_eligible_segments_with(Duration::from_secs(2), 4, |group, batch| {
                assert!(!batch.is_empty() && batch.len() <= 4);
                assert!(batch.is_sorted_by_key(|seg| (seg.device, seg.segment)));
                drain_batch_sizes.push(batch.len());
                group.reclaim_closed_segments_online(batch)
            })?;

        assert!(
            drain_batch_sizes.len() >= 3,
            "expected multiple bounded batches, got {drain_batch_sizes:?}"
        );
        assert_eq!(
            drain_batch_sizes.iter().sum::<usize>(),
            expected_eligible + 2 - 4
        );
        assert_eq!(
            stats.reclaimed_segments + drain_stats.reclaimed_segments,
            14
        );
        assert_eq!(
            stats.reclaimed_bytes + drain_stats.reclaimed_bytes,
            14 * SEGMENT_BYTES
        );
        assert_eq!(store.queued_pending_free_segments(), 0);
        assert_eq!(store.reusable_free_segments(), 14);

        // Verify persistence across reopen.
        drop(store);
        let reopened = open_store(dir.path(), "bounded-reclaim.img", limits);
        assert_eq!(reopened.get(b"pinned")?.unwrap().as_ref(), b"v1");
        assert_eq!(reopened.reusable_free_segments(), 14);
        Ok(())
    }

    #[test]
    fn bounded_reclaim_preserves_unreclaimed_batches_on_failure_and_retries_cleanly() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
        let store = create_store(
            dir.path(),
            "bounded-reclaim-retry.img",
            8 * 1024 * 1024 * 1024,
            limits,
        );

        let refs = allocate_closed_segments(&store, 10)?;
        let retire_gen = store.generation()?;
        assert_eq!(store.retire_closed_segments(&refs, retire_gen)?, 10);

        // Succeed on batch 1 (3 segments), fail on batch 2 (3 segments).
        let mut seen = 0usize;
        let err = store
            .reclaim_eligible_segments_with(Duration::from_secs(2), 3, |group, batch| {
                assert!(batch.len() <= 3);
                seen += 1;
                if seen == 2 {
                    return Err(Error::ResourceExhausted("injected batch failure".into()));
                }
                group.reclaim_closed_segments_online(batch)
            })
            .expect_err("second batch must fail");
        assert!(matches!(err, Error::ResourceExhausted(_)));

        // Batch 1 is durably reclaimed and removed; batches 2..4 remain queued for retry.
        assert_eq!(store.reusable_free_segments(), 3);
        assert_eq!(store.queued_pending_free_segments(), 7);

        // Retrying without faults reclaims the remaining 7 segments in batches of [3, 3, 1].
        let mut retry_batches = Vec::new();
        let retry_stats =
            store.reclaim_eligible_segments_with(Duration::from_secs(2), 3, |group, batch| {
                assert!(batch.len() <= 3);
                assert!(batch.is_sorted_by_key(|seg| (seg.device, seg.segment)));
                retry_batches.push(batch.len());
                group.reclaim_closed_segments_online(batch)
            })?;
        assert_eq!(retry_batches, vec![3, 3, 1]);
        assert_eq!(retry_stats.reclaimed_segments, 7);
        assert_eq!(retry_stats.reclaimed_bytes, 7 * SEGMENT_BYTES);
        assert_eq!(store.queued_pending_free_segments(), 0);
        assert_eq!(store.reusable_free_segments(), 10);
        Ok(())
    }

    #[test]
    fn bounded_reclaim_enforces_batch_cap_across_large_pending_queue() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
        let store = create_store(
            dir.path(),
            "bounded-reclaim-large-queue.img",
            512 * 1024 * 1024,
            limits,
        );

        store.transaction(|tx| tx.put(b"k", b"v"))?;
        let retire_gen = store.generation()?;
        let total_entries = MAX_RECLAIM_BATCH_SEGMENTS * 2 + 17;
        let synthetic: Vec<SegmentRef> = (0..total_entries as u64)
            .map(|seg| SegmentRef {
                device: 99,
                segment: seg,
                generation: 1,
            })
            .collect();
        assert_eq!(
            store.retire_closed_segments(&synthetic, retire_gen)?,
            total_entries
        );
        assert_eq!(store.queued_pending_free_segments(), total_entries as u64);

        let mut observed_batches = Vec::new();
        let stats = store.reclaim_eligible_segments_with(
            Duration::from_secs(2),
            MAX_RECLAIM_BATCH_SEGMENTS,
            |group, batch| {
                assert!(
                    !batch.is_empty() && batch.len() <= MAX_RECLAIM_BATCH_SEGMENTS,
                    "batch length {} exceeded MAX_RECLAIM_BATCH_SEGMENTS ({})",
                    batch.len(),
                    MAX_RECLAIM_BATCH_SEGMENTS
                );
                assert!(batch.is_sorted_by_key(|seg| (seg.device, seg.segment)));
                observed_batches.push(batch.len());
                group.reclaim_closed_segments_online(batch)
            },
        )?;

        assert_eq!(
            observed_batches,
            vec![MAX_RECLAIM_BATCH_SEGMENTS, MAX_RECLAIM_BATCH_SEGMENTS, 17]
        );
        assert_eq!(stats.reclaimed_segments, 0);
        assert_eq!(store.queued_pending_free_segments(), 0);
        Ok(())
    }

    #[test]
    fn bounded_reclaim_yields_writer_permit_between_batches_for_foreground_writers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
        let store = create_store(
            dir.path(),
            "bounded-reclaim-fg-progress.img",
            8 * 1024 * 1024 * 1024,
            limits,
        );

        let refs = allocate_closed_segments(&store, 9)?;
        let retire_gen = store.generation()?;
        assert_eq!(store.retire_closed_segments(&refs, retire_gen)?, 9);

        let batch1_started = std::sync::Arc::new(std::sync::Barrier::new(2));
        let fg_store = store.clone();
        let fg_barrier = batch1_started.clone();
        let fg_handle = std::thread::spawn(move || -> Result<()> {
            fg_barrier.wait();
            fg_store.transaction_wait(Duration::from_secs(5), |tx| {
                tx.put(b"fg_write", b"committed_mid_sweep")
            })?;
            Ok(())
        });

        let mut batch_sizes = Vec::new();
        let mut fg_seen_before_batch2 = false;
        let stats =
            store.reclaim_eligible_segments_with(Duration::from_secs(5), 3, |group, batch| {
                batch_sizes.push(batch.len());
                if batch_sizes.len() == 1 {
                    // Wake the foreground writer while Batch 1 holds the writer permit and wait
                    // until it is parked in `CommitQueue` behind Batch 1.
                    batch1_started.wait();
                    let wait_deadline = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < wait_deadline {
                        if store.inner.lock_admission()?.waiters > 0 {
                            break;
                        }
                        std::thread::yield_now();
                    }
                    assert!(
                        store.inner.lock_admission()?.waiters > 0,
                        "foreground writer should be queued behind batch 1"
                    );
                } else if batch_sizes.len() == 2 {
                    fg_seen_before_batch2 = store.get(b"fg_write")?.as_deref()
                        == Some(b"committed_mid_sweep".as_slice());
                }
                group.reclaim_closed_segments_online(batch)
            })?;

        fg_handle
            .join()
            .expect("foreground writer thread panicked")?;
        assert!(
            fg_seen_before_batch2,
            "foreground writer must make forward progress between batch 1 and batch 2"
        );
        assert_eq!(batch_sizes, vec![3, 3, 3]);
        assert_eq!(stats.reclaimed_segments, 9);
        assert_eq!(stats.reclaimed_bytes, 9 * SEGMENT_BYTES);
        assert_eq!(store.queued_pending_free_segments(), 0);
        assert_eq!(store.reusable_free_segments(), 9);
        assert_eq!(
            store.get(b"fg_write")?.as_deref(),
            Some(b"committed_mid_sweep".as_slice())
        );
        Ok(())
    }

    #[test]
    fn bounded_reclaim_caps_work_to_starting_backlog_under_concurrent_retirements() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
        let store = create_store(
            dir.path(),
            "bounded-reclaim-replenish-cap.img",
            8 * 1024 * 1024 * 1024,
            limits,
        );

        let initial_refs = allocate_closed_segments(&store, 6)?;
        let extra_refs = allocate_closed_segments(&store, 4)?;
        let retire_gen = store.generation()?;
        assert_eq!(store.retire_closed_segments(&initial_refs, retire_gen)?, 6);

        let mut first_pass_batches = Vec::new();
        let mut replenished = false;
        let first_stats =
            store.reclaim_eligible_segments_with(Duration::from_secs(5), 3, |group, batch| {
                first_pass_batches.push(batch.len());
                if !replenished {
                    replenished = true;
                    // Replenish the pending-free queue while the sweep is in progress.
                    assert_eq!(store.retire_closed_segments(&extra_refs, retire_gen)?, 4);
                }
                group.reclaim_closed_segments_online(batch)
            })?;

        // First pass must stop after its starting backlog (6 entries) rather than chasing newly
        // retired entries indefinitely.
        assert_eq!(first_pass_batches, vec![3, 3]);
        assert_eq!(first_stats.reclaimed_segments, 6);
        assert_eq!(store.queued_pending_free_segments(), 4);

        // Next pass drains the remaining 4 concurrently-retired segments cleanly.
        let mut second_pass_batches = Vec::new();
        let second_stats =
            store.reclaim_eligible_segments_with(Duration::from_secs(5), 3, |group, batch| {
                second_pass_batches.push(batch.len());
                group.reclaim_closed_segments_online(batch)
            })?;
        assert_eq!(second_pass_batches, vec![3, 1]);
        assert_eq!(second_stats.reclaimed_segments, 4);
        assert_eq!(store.queued_pending_free_segments(), 0);
        assert_eq!(store.reusable_free_segments(), 10);
        Ok(())
    }

    #[test]
    fn pinned_multi_batch_backlog_avoids_quadratic_queue_scans() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
        let store = create_store(
            dir.path(),
            "pinned-multi-batch-reclaim.img",
            16 * 1024 * 1024 * 1024,
            limits,
        );

        let all_refs = allocate_closed_segments(&store, 24)?;
        // Hold a reader snapshot strictly at or below every retirement generation below so
        // every batch remains queued in `pending_free`.
        let pinned_reader = store.snapshot()?;
        store
            .inner
            .reclaim
            .eligibility_scan_steps
            .store(0, Ordering::Relaxed);

        let mut retired_total = 0usize;
        for chunk in all_refs.chunks(4) {
            let retire_gen = store.generation()?;
            retired_total += store.retire_closed_segments(chunk, retire_gen)?;
            let stats = store.reclaim_eligible_segments_wait(Duration::from_secs(1))?;
            assert_eq!(
                stats.reclaimed_segments, 0,
                "pinned reader must prevent reclaiming queued segments"
            );
        }
        assert_eq!(retired_total, 24);
        assert_eq!(store.queued_pending_free_segments(), 24);
        assert_eq!(
            store
                .inner
                .reclaim
                .eligibility_scan_steps
                .load(Ordering::Relaxed),
            0,
            "pinned multi-batch reclaim must stay O(1) with zero pending_free queue scans"
        );

        // Once the pinned reader drops, all 24 queued segments reclaim cleanly in bounded batches.
        drop(pinned_reader);
        let stats = store.reclaim_eligible_segments_wait(Duration::from_secs(5))?;
        assert_eq!(stats.reclaimed_segments, 24);
        assert_eq!(store.queued_pending_free_segments(), 0);
        assert_eq!(store.reusable_free_segments(), 24);
        Ok(())
    }
}
