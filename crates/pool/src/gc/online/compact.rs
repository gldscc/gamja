//! Phase 2A token-bucket throttled CAS micro-batch chunk relocation.

use super::engine::OnlineGcEngine;
use crate::gc::{
    mark::{self, OnlineMarks},
    native,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use volume::{SegmentRef, Snapshot};

/// Deterministic token-bucket throttler keeping background compaction bandwidth bounded.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub(crate) fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let rate = rate_bytes_per_sec.max(1);
        let burst = burst_bytes.max(1);
        Self {
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            tokens: burst as f64,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        if elapsed.is_zero() {
            return;
        }
        let added = elapsed.as_secs_f64() * self.rate_bytes_per_sec as f64;
        self.tokens = (self.tokens + added).min(self.burst_bytes as f64);
        self.last_refill = now;
    }

    /// Consume `bytes` tokens, sleeping in bounded interruptible slices if needed.
    /// Returns the total time spent sleeping for throttling observability/tests.
    pub(crate) fn acquire(
        &mut self,
        bytes: u64,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<Duration> {
        let mut remaining = bytes;
        let mut slept = Duration::ZERO;
        while remaining > 0 {
            let step = remaining.min(self.burst_bytes);
            loop {
                if stop.load(Ordering::Acquire) {
                    return Err(Error::ResourceExhausted(
                        "online GC stopped during compaction throttle".into(),
                    ));
                }
                let now = Instant::now();
                self.refill(now);
                if self.tokens >= step as f64 {
                    self.tokens -= step as f64;
                    remaining -= step;
                    break;
                }
                if now >= deadline {
                    return Err(Error::ResourceExhausted(
                        "online GC deadline exceeded during compaction throttle".into(),
                    ));
                }
                let deficit = step as f64 - self.tokens;
                let needed_secs = deficit / self.rate_bytes_per_sec as f64;
                let wait = Duration::from_secs_f64(needed_secs.max(0.0005))
                    .min(Duration::from_millis(20))
                    .min(deadline.saturating_duration_since(now));
                if wait.is_zero() {
                    return Err(Error::ResourceExhausted(
                        "online GC deadline exceeded during compaction throttle".into(),
                    ));
                }
                let before = Instant::now();
                // Sync online-GC rate-limiter sleep inside dedicated pool compaction thread.
                #[allow(clippy::disallowed_methods)]
                thread::sleep(wait);
                slept = slept.saturating_add(before.elapsed());
            }
        }
        Ok(slept)
    }
}

#[derive(Default)]
pub(super) struct CompactStats {
    pub(super) moved: u64,
    pub(super) bytes: u64,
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

    let prefix = native::kind_prefix(native::LOCATOR);
    let mut rows = snap_mark.try_clone()?.export(Some(&prefix))?;
    while let Some(row) = rows.next_row()? {
        check()?;
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let loc = native::Locator::decode(dataset, handle, row.value())?;
        if volume::journal::is_segment_address(loc.address) {
            continue;
        }
        let seg = SegmentRef::from_address(loc.address);
        if !candidate_set.contains(&seg) {
            continue;
        }
        if marks.get(&mark::chunk(dataset, handle))?.is_none() {
            continue;
        }
        let encoded = native::encoded_chunk(snap_mark, loc)?;
        let len = encoded.len();
        if !live_batch.is_empty()
            && (live_batch.len() >= engine.config.max_batch_chunks
                || live_batch_bytes.saturating_add(len) > max_batch_bytes)
        {
            bucket.acquire(live_batch_bytes as u64, deadline, &engine.stop)?;
            let (moved, bytes, skipped) = commit_relocate_batch(engine, &live_batch)?;
            stats.moved = stats.moved.saturating_add(moved);
            stats.bytes = stats.bytes.saturating_add(bytes);
            stats.skipped = stats.skipped.saturating_add(skipped);
            live_batch.clear();
            live_batch_bytes = 0;
        }
        live_batch_bytes = live_batch_bytes.saturating_add(len);
        live_batch.push((dataset, handle, loc, encoded));
    }
    drop(rows);
    if !live_batch.is_empty() {
        bucket.acquire(live_batch_bytes as u64, deadline, &engine.stop)?;
        let (moved, bytes, skipped) = commit_relocate_batch(engine, &live_batch)?;
        stats.moved = stats.moved.saturating_add(moved);
        stats.bytes = stats.bytes.saturating_add(bytes);
        stats.skipped = stats.skipped.saturating_add(skipped);
    }
    Ok(stats)
}

/// Relocate a bounded micro-batch of surviving chunks with CAS on each `LOCATOR` key.
pub(super) fn commit_relocate_batch(
    engine: &OnlineGcEngine,
    batch: &[(DatasetId, u64, native::Locator, Vec<u8>)],
) -> Result<(u64, u64, u64)> {
    let mut tx = engine
        .store
        .begin_write_wait(engine.config.tx_wait_timeout)?;
    let mut moved = 0u64;
    let mut bytes = 0u64;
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
                moved += 1;
                bytes = bytes.saturating_add(encoded.len() as u64);
            }
            _ => {
                skipped += 1;
            }
        }
    }
    tx.commit()?;
    Ok((moved, bytes, skipped))
}
