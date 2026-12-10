//! Retention bounds, segment sizing, oldest-segment eviction, single-batch read, and tail truncation.

use super::{
    CatchupLog,
    log::{Inner, read_verified_frame_from_file, sync_dir},
};
use contracts::replication::ReplicatedBatch;
use model::{Error, Result, binary::frame};
use parking_lot::Mutex;
use std::{
    fs::{self, File, OpenOptions},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) const MIN_CATCHUP_BYTES: u64 = 64 * 1024;

#[cfg(test)]
#[derive(Default)]
pub(super) struct RetentionFaults {
    pub(super) fail_next_unlinks: usize,
    pub(super) fail_next_dir_syncs: usize,
    pub(super) unlink_attempts: usize,
    pub(super) dir_sync_attempts: usize,
}

/// Tracks catch-up segment deletions whose removal is not yet durably known on disk.
#[derive(Default)]
pub(super) struct PendingDeletions {
    /// Bytes of already-unlinked segments awaiting a durable `sync_dir(dir)`.
    pub(super) unlinked_bytes: u64,
    /// Number of already-unlinked segments awaiting a durable `sync_dir(dir)`.
    pub(super) unlinked_count: usize,
    /// True whenever an unlink has occurred since the last durable `sync_dir(dir)`.
    pub(super) needs_dir_sync: bool,
    /// Highest `max_evictable_order` authorized by a retention pass that left pending work.
    pub(super) retry_evictable_order: u64,
    #[cfg(test)]
    pub(super) faults: RetentionFaults,
}

impl PendingDeletions {
    pub(super) fn record_unlinked(&mut self, file_len: u64) {
        self.unlinked_bytes = self.unlinked_bytes.saturating_add(file_len);
        self.unlinked_count = self.unlinked_count.saturating_add(1);
        self.needs_dir_sync = true;
    }

    pub(super) fn clear_dir_sync(&mut self) {
        self.unlinked_bytes = 0;
        self.unlinked_count = 0;
        self.needs_dir_sync = false;
    }

    pub(super) fn note_retry_evictable_order(&mut self, max_evictable_order: u64) {
        self.retry_evictable_order = self.retry_evictable_order.max(max_evictable_order);
    }
}

impl Inner {
    pub(super) fn total_bytes(&self) -> u64 {
        self.retained_bytes
            .saturating_add(self.pending_deletes.unlinked_bytes)
    }

    pub(super) fn pending_delete_bytes(&self) -> u64 {
        let failed_unlink_bytes = self
            .segments
            .iter()
            .filter(|seg| seg.eviction_pending)
            .map(|seg| seg.file_len)
            .fold(0u64, u64::saturating_add);
        failed_unlink_bytes.saturating_add(self.pending_deletes.unlinked_bytes)
    }

    pub(super) fn pending_delete_count(&self) -> usize {
        let failed_unlink_count = self
            .segments
            .iter()
            .filter(|seg| seg.eviction_pending)
            .count();
        failed_unlink_count.saturating_add(self.pending_deletes.unlinked_count)
    }

    pub(super) fn has_pending_unlinks(&self) -> bool {
        self.segments.iter().any(|seg| seg.eviction_pending)
    }
}

pub(super) fn validate_max_bytes(max_bytes: u64) -> Result<()> {
    if max_bytes < MIN_CATCHUP_BYTES {
        return Err(Error::InvalidArgument(
            "catchup log max_bytes must be at least 64 KiB".into(),
        ));
    }
    Ok(())
}

pub(super) fn segment_target_bytes(max_bytes: u64) -> u64 {
    (max_bytes / 4).clamp(MIN_CATCHUP_BYTES / 2, 4 * 1024 * 1024)
}

fn unlink_segment_file(path: &Path, pending: &mut PendingDeletions) -> Result<()> {
    #[cfg(test)]
    {
        pending.faults.unlink_attempts = pending.faults.unlink_attempts.saturating_add(1);
        if pending.faults.fail_next_unlinks > 0 {
            pending.faults.fail_next_unlinks -= 1;
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected catchup segment unlink failure",
            )));
        }
    }
    #[cfg(not(test))]
    let _ = pending;

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::Io(err)),
    }
}

fn check_dir_sync_fault(pending: &mut PendingDeletions) -> Result<()> {
    #[cfg(test)]
    {
        pending.faults.dir_sync_attempts = pending.faults.dir_sync_attempts.saturating_add(1);
        if pending.faults.fail_next_dir_syncs > 0 {
            pending.faults.fail_next_dir_syncs -= 1;
            return Err(Error::Io(std::io::Error::other(
                "injected catchup retention dir sync failure",
            )));
        }
    }
    #[cfg(not(test))]
    let _ = pending;
    Ok(())
}

fn sync_retention_dir(dir: &Path, inner_mutex: &Mutex<Inner>) -> Result<()> {
    check_dir_sync_fault(&mut inner_mutex.lock().pending_deletes)?;
    sync_dir(dir)?;
    inner_mutex.lock().pending_deletes.clear_dir_sync();
    Ok(())
}

/// Evict oldest closed segments whose `last_order <= max_evictable_order` until
/// `retained_bytes <= max_bytes` (always retaining >= 1 segment), keeping failed
/// unlinks in `inner.segments` + accounting and retaining unlinked bytes until
/// `sync_dir(dir)` durably succeeds.
pub(super) fn evict_excess_segments(
    dir: &Path,
    inner_mutex: &Mutex<Inner>,
    max_bytes: u64,
    max_evictable_order: u64,
) -> Result<()> {
    // Finish any previously failed directory sync before deciding whether more
    // segments must be unlinked.
    if inner_mutex.lock().pending_deletes.needs_dir_sync
        && let Err(err) = sync_retention_dir(dir, inner_mutex)
    {
        let mut inner = inner_mutex.lock();
        if inner.retained_bytes > max_bytes
            && inner.segments.len() > 1
            && inner
                .segments
                .front()
                .is_some_and(|oldest| oldest.last_order <= max_evictable_order)
        {
            inner
                .pending_deletes
                .note_retry_evictable_order(max_evictable_order);
        }
        return Err(err);
    }

    let (unlink_err, needs_dir_sync) = {
        let mut inner = inner_mutex.lock();
        let mut unlink_err = None;
        while inner.segments.len() > 1 {
            let Some(oldest) = inner.segments.front() else {
                break;
            };
            let should_evict = inner.retained_bytes > max_bytes || oldest.eviction_pending;
            if !should_evict || oldest.last_order > max_evictable_order {
                break;
            }
            let path = oldest.path.clone();
            match unlink_segment_file(&path, &mut inner.pending_deletes) {
                Ok(()) => {
                    if let Some(evicted) = inner.segments.pop_front() {
                        inner.retained_bytes =
                            inner.retained_bytes.saturating_sub(evicted.file_len);
                        inner.pending_deletes.record_unlinked(evicted.file_len);
                    }
                    inner.earliest_retained_order =
                        inner.segments.front().map_or(0, |s| s.first_order);
                }
                Err(err) => {
                    if let Some(front) = inner.segments.front_mut() {
                        front.eviction_pending = true;
                    }
                    inner
                        .pending_deletes
                        .note_retry_evictable_order(max_evictable_order);
                    unlink_err = Some(err);
                    // Stop oldest-first eviction on the first unlink failure so we
                    // never delete a newer segment and create a hole in retained orders.
                    break;
                }
            }
        }
        if unlink_err.is_none() && !inner.has_pending_unlinks() {
            inner.pending_deletes.retry_evictable_order = 0;
        }
        (unlink_err, inner.pending_deletes.needs_dir_sync)
    };

    let dir_sync_err = if needs_dir_sync {
        sync_retention_dir(dir, inner_mutex).err()
    } else {
        None
    };

    if let Some(err) = dir_sync_err {
        return Err(err);
    }
    if let Some(err) = unlink_err {
        return Err(err);
    }
    Ok(())
}

/// Read and verify the retained [`ReplicatedBatch`] containing `order`, if present.
pub(super) fn read_batch_at(log: &CatchupLog, order: u64) -> Result<Option<ReplicatedBatch>> {
    let target = {
        let guard = log.inner.lock();
        let seg_pos = guard.segments.partition_point(|seg| seg.last_order < order);
        let Some(seg) = guard.segments.get(seg_pos) else {
            return Ok(None);
        };
        if order < seg.first_order {
            return Ok(None);
        }
        let frame_pos = seg.frames.partition_point(|f| f.last_order < order);
        seg.frames
            .get(frame_pos)
            .filter(|f| f.first_order <= order && order <= f.last_order)
            .map(|f| (seg.path.clone(), f.clone()))
    };
    let Some((path, frame_idx)) = target else {
        return Ok(None);
    };
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if frame_idx.last_order < log.earliest_retained_order() {
                return Ok(None);
            }
            return Err(Error::Io(err));
        }
        Err(err) => return Err(Error::Io(err)),
    };
    Ok(Some(read_verified_frame_from_file(
        &mut file, &frame_idx, &log.store,
    )?))
}

/// Durably truncate all uncommitted frames with `order >= from_order` (`from_order > committed_order`).
pub(super) fn truncate_segments_from(
    dir: &Path,
    inner: &mut Inner,
    from_order: u64,
    committed_order: u64,
    syncs: &AtomicU64,
) -> Result<()> {
    if from_order <= committed_order {
        return Err(Error::Conflict(
            "cannot truncate committed Raft log entries".into(),
        ));
    }
    if inner.last_order < from_order {
        return Ok(());
    }

    // Validate before mutating or unlinking any tail segment so a split-frame
    // rejection leaves disk and in-memory state untouched.
    let split_pos = inner
        .segments
        .partition_point(|seg| seg.last_order < from_order);
    if let Some(seg) = inner.segments.get(split_pos)
        && seg.first_order < from_order
    {
        let keep = seg.frames.partition_point(|f| f.last_order < from_order);
        if let Some(split_frame) = seg.frames.get(keep)
            && split_frame.first_order < from_order
        {
            return Err(Error::Conflict(
                "cannot truncate inside a multi-entry catchup frame".into(),
            ));
        }
    }

    inner.active_file = None;
    while let Some(path) = inner
        .segments
        .back()
        .filter(|seg| seg.first_order >= from_order)
        .map(|seg| seg.path.clone())
    {
        unlink_segment_file(&path, &mut inner.pending_deletes)?;
        if let Some(seg) = inner.segments.pop_back() {
            inner.retained_bytes = inner.retained_bytes.saturating_sub(seg.file_len);
            inner.pending_deletes.record_unlinked(seg.file_len);
            inner.earliest_retained_order = inner.segments.front().map_or(0, |s| s.first_order);
            inner.last_order = inner.segments.back().map_or(0, |s| s.last_order);
        }
    }

    if let Some(tail) = inner.segments.back()
        && tail.last_order >= from_order
    {
        let keep = tail.frames.partition_point(|f| f.last_order < from_order);
        if keep == 0 {
            let path = tail.path.clone();
            unlink_segment_file(&path, &mut inner.pending_deletes)?;
            if let Some(seg) = inner.segments.pop_back() {
                inner.retained_bytes = inner.retained_bytes.saturating_sub(seg.file_len);
                inner.pending_deletes.record_unlinked(seg.file_len);
            }
        } else {
            let new_len = tail.frames[keep].offset;
            let file = OpenOptions::new().read(true).write(true).open(&tail.path)?;
            frame::truncate(&file, new_len)?;
            syncs.fetch_add(1, Ordering::Relaxed);
            let tail = inner
                .segments
                .back_mut()
                .ok_or_else(|| Error::Corruption("missing tail catchup segment".into()))?;
            let removed_bytes = tail.file_len.saturating_sub(new_len);
            tail.frames.truncate(keep);
            tail.file_len = new_len;
            tail.last_order = tail.frames.last().map_or(0, |f| f.last_order);
            inner.retained_bytes = inner.retained_bytes.saturating_sub(removed_bytes);
        }
    }

    inner.earliest_retained_order = inner.segments.front().map_or(0, |s| s.first_order);
    inner.last_order = inner.segments.back().map_or(0, |s| s.last_order);
    inner.pending_deletes.retry_evictable_order = inner
        .pending_deletes
        .retry_evictable_order
        .min(committed_order);
    if inner.segments.len() <= 1 {
        for seg in &mut inner.segments {
            seg.eviction_pending = false;
        }
    }

    if inner.pending_deletes.needs_dir_sync {
        check_dir_sync_fault(&mut inner.pending_deletes)?;
        sync_dir(dir)?;
        inner.pending_deletes.clear_dir_sync();
    }
    Ok(())
}
