//! Retention bounds, segment sizing, oldest-segment eviction, single-batch read, and tail truncation.

use super::{
    CatchupLog,
    log::{Inner, read_verified_frame_from_file, sync_dir},
};
use contracts::replication::ReplicatedBatch;
use model::{Error, Result, binary::frame};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) const MIN_CATCHUP_BYTES: u64 = 64 * 1024;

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

/// Evict oldest closed segments whose `last_order <= max_evictable_order` until
/// `total_bytes <= max_bytes` (always retaining >= 1 segment).
pub(super) fn evict_excess_segments(
    inner: &mut Inner,
    max_bytes: u64,
    max_evictable_order: u64,
) -> Vec<PathBuf> {
    let mut evicted_paths = Vec::new();
    while inner.total_bytes > max_bytes && inner.segments.len() > 1 {
        let can_evict = inner
            .segments
            .front()
            .is_some_and(|oldest| oldest.last_order <= max_evictable_order);
        if !can_evict {
            break;
        }
        if let Some(oldest) = inner.segments.pop_front() {
            inner.total_bytes = inner.total_bytes.saturating_sub(oldest.file_len);
            evicted_paths.push(oldest.path);
        }
    }
    if !evicted_paths.is_empty() {
        inner.earliest_retained_order = inner.segments.front().map_or(0, |s| s.first_order);
    }
    evicted_paths
}

pub(super) fn unlink_evicted_segments(dir: &Path, evicted_paths: Vec<PathBuf>) {
    if evicted_paths.is_empty() {
        return;
    }
    for path in evicted_paths {
        let _ = fs::remove_file(&path);
    }
    let _ = sync_dir(dir);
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

    inner.active_file = None;
    let mut unlinked = Vec::new();
    while inner
        .segments
        .back()
        .is_some_and(|seg| seg.first_order >= from_order)
    {
        if let Some(seg) = inner.segments.pop_back() {
            inner.total_bytes = inner.total_bytes.saturating_sub(seg.file_len);
            unlinked.push(seg.path);
        }
    }

    if let Some(tail) = inner.segments.back_mut()
        && tail.last_order >= from_order
    {
        let keep = tail.frames.partition_point(|f| f.last_order < from_order);
        if let Some(split_frame) = tail.frames.get(keep)
            && split_frame.first_order < from_order
        {
            return Err(Error::Conflict(
                "cannot truncate inside a multi-entry catchup frame".into(),
            ));
        }
        if keep == 0 {
            if let Some(seg) = inner.segments.pop_back() {
                inner.total_bytes = inner.total_bytes.saturating_sub(seg.file_len);
                unlinked.push(seg.path);
            }
        } else {
            let new_len = tail.frames[keep].offset;
            let file = OpenOptions::new().read(true).write(true).open(&tail.path)?;
            frame::truncate(&file, new_len)?;
            syncs.fetch_add(1, Ordering::Relaxed);
            let removed_bytes = tail.file_len.saturating_sub(new_len);
            tail.frames.truncate(keep);
            tail.file_len = new_len;
            tail.last_order = tail.frames.last().map_or(0, |f| f.last_order);
            inner.total_bytes = inner.total_bytes.saturating_sub(removed_bytes);
        }
    }

    for path in &unlinked {
        let _ = fs::remove_file(path);
    }
    if !unlinked.is_empty() {
        sync_dir(dir)?;
    }

    inner.earliest_retained_order = inner.segments.front().map_or(0, |s| s.first_order);
    inner.last_order = inner.segments.back().map_or(0, |s| s.last_order);
    Ok(())
}
