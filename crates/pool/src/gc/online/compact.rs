//! Phase 2A token-bucket throttled CAS micro-batch chunk relocation.

use super::engine::OnlineGcEngine;
use crate::gc::{
    Stats, for_each_native_locator,
    mark::OnlineMarks,
    native,
    prune::{LocatorAction, classify_locator},
};
pub(crate) use model::BandwidthBucket as TokenBucket;
use model::{DatasetId, Result};
use std::{collections::BTreeSet, time::Instant};
use volume::{SegmentRef, Snapshot};

#[derive(Default)]
pub(super) struct CompactStats {
    pub(super) gc: Stats,
    pub(super) skipped: u64,
}

pub(super) struct RelocateRequest<'a> {
    pub(super) candidate_set: &'a BTreeSet<SegmentRef>,
    pub(super) max_batch_bytes: usize,
    pub(super) deadline: Instant,
    pub(super) check: &'a dyn Fn() -> Result<()>,
}

pub(super) fn relocate_candidates(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    marks: &mut OnlineMarks,
    bucket: &mut TokenBucket,
    req: RelocateRequest<'_>,
) -> Result<CompactStats> {
    let RelocateRequest {
        candidate_set,
        max_batch_bytes,
        deadline,
        check,
    } = req;
    let mut stats = CompactStats::default();
    let mut live_batch: Vec<(DatasetId, u64, native::Locator, Vec<u8>)> =
        Vec::with_capacity(engine.config.max_batch_chunks);
    let mut live_batch_bytes = 0usize;

    for_each_native_locator(snap_mark, 1, check, |dataset, handle, loc| {
        if volume::journal::is_segment_address(loc.address) {
            return Ok(());
        }
        let seg = SegmentRef::from_address(loc.address);
        if !candidate_set.contains(&seg) {
            return Ok(());
        }
        if classify_locator(marks, dataset, handle, loc, true)? != LocatorAction::Relocate {
            return Ok(());
        }
        let encoded = native::encoded_chunk(snap_mark, loc)?;
        let len = encoded.len();
        if !live_batch.is_empty()
            && (live_batch.len() >= engine.config.max_batch_chunks
                || live_batch_bytes.saturating_add(len) > max_batch_bytes)
        {
            bucket.acquire(live_batch_bytes as u64, deadline, &engine.stop)?;
            let skipped = commit_relocate_batch(engine, &live_batch, &mut stats.gc)?;
            stats.skipped = stats.skipped.saturating_add(skipped);
            live_batch.clear();
            live_batch_bytes = 0;
        }
        live_batch_bytes = live_batch_bytes.saturating_add(len);
        live_batch.push((dataset, handle, loc, encoded));
        Ok(())
    })?;
    if !live_batch.is_empty() {
        bucket.acquire(live_batch_bytes as u64, deadline, &engine.stop)?;
        let skipped = commit_relocate_batch(engine, &live_batch, &mut stats.gc)?;
        stats.skipped = stats.skipped.saturating_add(skipped);
    }
    Ok(stats)
}

/// Relocate a bounded micro-batch of surviving chunks with CAS on each `LOCATOR` key.
pub(super) fn commit_relocate_batch(
    engine: &OnlineGcEngine,
    batch: &[(DatasetId, u64, native::Locator, Vec<u8>)],
    gc_stats: &mut Stats,
) -> Result<u64> {
    let mut tx = engine
        .store
        .begin_write_wait(engine.config.tx_wait_timeout)?;
    let mut moved: Vec<u64> = Vec::new();
    let mut skipped = 0u64;
    for (dataset, handle, old_loc, encoded) in batch {
        let key = native::locator(*dataset, *handle);
        let old_bytes = old_loc.encode();
        match tx.get(&key)? {
            Some(current) if current.as_ref() == old_bytes.as_slice() => {
                let new_addr = tx.append_bytes(encoded)?;
                let mut new_loc = *old_loc;
                new_loc.address = new_addr;
                tx.put(&key, &new_loc.encode())?;
                moved.push(encoded.len() as u64);
            }
            _ => {
                skipped += 1;
            }
        }
    }
    tx.commit()?;
    for bytes in moved {
        gc_stats.record_copied_chunk(bytes)?;
    }
    Ok(skipped)
}
