use std::{sync::atomic::Ordering, time::Duration};

use super::{Store, fenced, reserve_working};
use crate::{
    Error, Result,
    device::{OnlineReclaimStats, SegmentRef, SnapshotReader},
};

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
            match queue.entry(seg) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(retired_at_gen);
                    newly_queued += 1;
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if retired_at_gen < *slot.get() {
                        *slot.get_mut() = retired_at_gen;
                    }
                }
            }
        }
        self.inner
            .reclaim
            .pending_free_count
            .store(queue.len() as u64, Ordering::Release);
        Ok(newly_queued)
    }

    /// Release epoch-eligible `pending_free` segments into the on-disk free-segment bank via
    /// the 3-bank atomic swap without draining concurrent readers or writers.
    pub fn reclaim_eligible_segments(&self) -> Result<OnlineReclaimStats> {
        self.reclaim_eligible_segments_wait(Duration::from_secs(2))
    }

    /// Bounded-wait variant of [`Self::reclaim_eligible_segments`].
    pub fn reclaim_eligible_segments_wait(&self, timeout: Duration) -> Result<OnlineReclaimStats> {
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

        // Fast pre-check before taking writer admission: skip if no entry is epoch-eligible.
        {
            let min_reader = self.min_active_reader_gen_checked()?;
            let queue = self.inner.lock_pending_free()?;
            let any_eligible = queue
                .values()
                .any(|&retired_at| min_reader.is_none_or(|g| g > retired_at));
            if !any_eligible {
                return Ok(OnlineReclaimStats::default());
            }
        }

        let _permit = self.wait_writer_permit(timeout)?;
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        if group.is_fenced() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }

        let last_swap = group.last_bank_swap_gen();
        let pre_min_reader = self.min_active_reader_gen_checked()?;
        if pre_min_reader.is_some_and(|g| g < last_swap) {
            return Ok(OnlineReclaimStats::default());
        }
        let max_pre_retired = {
            let queue = self.inner.lock_pending_free()?;
            queue
                .values()
                .copied()
                .filter(|&retired_at| pre_min_reader.is_none_or(|g| g > retired_at))
                .max()
        };
        let Some(max_pre_retired) = max_pre_retired else {
            return Ok(OnlineReclaimStats::default());
        };

        // Ensure both recovery root slots reference the active bank and generations >= max_pre_retired,
        // and advance `published` strictly past `max_pre_retired` BEFORE the final reader check so no
        // new reader can obtain a generation `<= max_pre_retired` after this point.
        if group.needs_pre_reclaim_commit(max_pre_retired) {
            let root = group.root();
            let commit = group.commit(root);
            self.inner.finish_online_commit(&group, commit, None)?;
        }

        let min_reader = self.min_active_reader_gen_checked()?;
        if min_reader.is_some_and(|g| g < group.last_bank_swap_gen()) {
            return Ok(OnlineReclaimStats::default());
        }

        let active_cursors = group.active_cursor_segments();
        let eligible: Vec<(SegmentRef, u64)> = {
            let queue = self.inner.lock_pending_free()?;
            queue
                .iter()
                .filter(|&(&seg, &retired_at)| {
                    min_reader.is_none_or(|g| g > retired_at)
                        && !active_cursors
                            .iter()
                            .any(|c| c.device == seg.device && c.segment == seg.segment)
                })
                .map(|(&seg, &retired_at)| (seg, retired_at))
                .collect()
        };
        if eligible.is_empty() {
            return Ok(OnlineReclaimStats::default());
        }

        let seg_refs: Vec<SegmentRef> = eligible.iter().map(|&(seg, _)| seg).collect();
        let reclaim_res = group.reclaim_closed_segments_online(&seg_refs);
        let stats = match reclaim_res {
            Ok(stats) => {
                if stats.reclaimed_segments > 0 {
                    self.inner.finish_online_commit(&group, Ok(()), None)?;
                    if let Ok(free) = group.pending_free_segments() {
                        self.inner
                            .reclaim
                            .last_pending_free_segments
                            .store(free, Ordering::Relaxed);
                    }
                }
                stats
            }
            Err(error) => {
                if group.is_fenced() {
                    self.inner.fenced.store(true, Ordering::Release);
                }
                return Err(error);
            }
        };

        {
            let mut queue = self.inner.lock_pending_free()?;
            for (seg, _) in eligible {
                queue.remove(&seg);
            }
            self.inner
                .reclaim
                .pending_free_count
                .store(queue.len() as u64, Ordering::Release);
        }
        Ok(stats)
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
