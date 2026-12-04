//! Retention bounds, segment sizing, and oldest-segment eviction policy.

use super::log::{Inner, sync_dir};
use model::{Error, Result};
use std::{
    fs,
    path::{Path, PathBuf},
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

/// Evict oldest closed segments until `total_bytes <= max_bytes` (always retaining >= 1 segment).
pub(super) fn evict_excess_segments(inner: &mut Inner, max_bytes: u64) -> Vec<PathBuf> {
    let mut evicted_paths = Vec::new();
    while inner.total_bytes > max_bytes && inner.segments.len() > 1 {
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
