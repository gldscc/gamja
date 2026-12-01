//! Bounded durable BLAKE3-framed Tier 1 catch-up log for `FetchLog` follower sync.
//!
//! Stores replicated batches in rotated `.clog` segment files capped at
//! `max_catchup_bytes` (default 64 MiB), tearing down incomplete tail frames cleanly
//! on reopen and failing closed with `Error::Conflict` if a lagging follower requests
//! orders older than `earliest_retained_order`.

mod backfill;
mod codec;
mod log;
mod retention;

pub use backfill::FetchSlice;

use codec::{encode_batch, encode_frame_header};
use contracts::replication::{MAX_REPLICATED_BATCH_PAYLOAD_BYTES, ReplicatedBatch};
use log::{
    EncodedFrame, Inner, SegmentAppendTarget, append_frame_to_active_segment, ensure_dir,
    load_segments_from_dir, poisoned,
};
use model::{ChunkId, Error, MutexExt, Result};
use retention::{
    evict_excess_segments, segment_target_bytes, unlink_evicted_segments, validate_max_bytes,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use volume::Store;

/// Default maximum disk budget for the Tier 1 catch-up log (64 MiB).
pub const DEFAULT_MAX_CATCHUP_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const FRAME_MAGIC: &[u8; 8] = b"GJCL0001";
pub(super) const FRAME_HEADER_BYTES: usize = 8 + 8 + 8 + 8 + 32 + 4 + 32; // 100 bytes
pub(super) const MAX_FRAME_BODY_BYTES: usize = MAX_REPLICATED_BATCH_PAYLOAD_BYTES + 256 * 1024;

/// Bounded durable segmented catch-up log backed by BLAKE3-sealed frames.
pub struct CatchupLog {
    dir: PathBuf,
    store: Arc<Store>,
    max_bytes: u64,
    segment_target_bytes: u64,
    inner: Mutex<Inner>,
}

impl CatchupLog {
    /// Open or create a durable catch-up log in `dir` capped at `max_bytes`.
    pub fn open(dir: PathBuf, store: Arc<Store>, max_bytes: u64) -> Result<Self> {
        validate_max_bytes(max_bytes)?;
        ensure_dir(&dir)?;
        let segment_target_bytes = segment_target_bytes(max_bytes);
        let (segments, total_bytes, active_file) = load_segments_from_dir(&dir, &store)?;
        let earliest_retained_order = segments.front().map_or(0, |s| s.first_order);
        let last_order = segments.back().map_or(0, |s| s.last_order);

        Ok(Self {
            dir,
            store,
            max_bytes,
            segment_target_bytes,
            inner: Mutex::new(Inner {
                segments,
                active_file,
                total_bytes,
                earliest_retained_order,
                last_order,
            }),
        })
    }

    pub fn earliest_retained_order(&self) -> u64 {
        self.inner.lock_or_recover().earliest_retained_order
    }

    pub fn last_order(&self) -> u64 {
        self.inner.lock_or_recover().last_order
    }

    pub fn total_bytes(&self) -> u64 {
        self.inner.lock_or_recover().total_bytes
    }

    /// Look up the recorded `batch_digest` for an exact `[first_order..=last_order]` batch.
    pub fn lookup_digest(&self, first_order: u64, last_order: u64) -> Option<ChunkId> {
        let guard = self.inner.lock_or_recover();
        for seg in guard.segments.iter().rev() {
            if last_order < seg.first_order || first_order > seg.last_order {
                continue;
            }
            if let Ok(pos) = seg
                .frames
                .binary_search_by_key(&first_order, |f| f.first_order)
            {
                let frame = &seg.frames[pos];
                if frame.last_order == last_order {
                    return Some(frame.digest);
                }
            }
        }
        None
    }

    /// Durably append one validated [`ReplicatedBatch`] to the catch-up log.
    /// Idempotent if the exact `[first_order..=last_order]` batch with identical digest is already present.
    pub fn append(&self, batch: &ReplicatedBatch) -> Result<()> {
        batch.validate()?;
        let first_order = batch.first_order();
        let last_order = batch.last_order();
        let digest = batch.batch_digest();

        let body = encode_batch(batch)?;
        if body.len() > MAX_FRAME_BODY_BYTES {
            return Err(Error::InvalidArgument(
                "encoded replicated batch exceeds catchup frame bound",
            ));
        }
        let frame_len = FRAME_HEADER_BYTES + body.len();
        let _memory = self.store.reserve_memory(frame_len)?;
        let header = encode_frame_header(first_order, last_order, batch.term, digest, &body);

        let mut inner = self.inner.lock().map_err(|_| poisoned())?;

        // Idempotency / duplicate check.
        if inner.last_order != 0 && last_order <= inner.last_order {
            for seg in inner.segments.iter().rev() {
                if last_order < seg.first_order || first_order > seg.last_order {
                    continue;
                }
                if let Ok(pos) = seg
                    .frames
                    .binary_search_by_key(&first_order, |f| f.first_order)
                {
                    let existing = &seg.frames[pos];
                    if existing.last_order == last_order && existing.digest == digest {
                        return Ok(());
                    }
                    return Err(Error::Corruption(
                        "catchup log append conflicts with existing batch digest".into(),
                    ));
                }
            }
            // Already pruned or covered by a different batch boundary.
            return Ok(());
        }

        if inner.last_order != 0 && first_order != inner.last_order + 1 {
            return Err(Error::Conflict(format!(
                "catchup log gap: expected order {}, got {first_order}",
                inner.last_order + 1
            )));
        }

        append_frame_to_active_segment(
            SegmentAppendTarget {
                dir: &self.dir,
                segment_target_bytes: self.segment_target_bytes,
            },
            &mut inner,
            EncodedFrame {
                first_order,
                last_order,
                term: batch.term,
                digest,
                header: &header,
                body: &body,
            },
        )?;

        let evicted_paths = evict_excess_segments(&mut inner, self.max_bytes);
        drop(inner);
        unlink_evicted_segments(&self.dir, evicted_paths);
        Ok(())
    }

    /// Fetch committed batches strictly after `after_order` within `max_entries` and `max_bytes`.
    ///
    /// Fails closed with `Error::Conflict` if `after_order + 1 < earliest_retained_order`.
    pub fn fetch(
        &self,
        after_order: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<FetchSlice> {
        backfill::fetch_slice(self, after_order, max_entries, max_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::retention::MIN_CATCHUP_BYTES;
    use super::*;
    use crate::Pool;
    use crate::replication::test_support::dummy_batch;
    use crate::test_support::grp_id;
    use bytes::Bytes;
    use std::{fs, path::Path, thread};
    use volume::Limits;

    fn test_batch(order: u64, payload_bytes: usize) -> ReplicatedBatch {
        dummy_batch(
            grp_id(7),
            1,
            order,
            u64::from(order > 1),
            Bytes::from(vec![(order & 0xff) as u8; payload_bytes]),
        )
    }

    fn segment_orders_on_disk(dir: &Path) -> Result<Vec<u64>> {
        let mut orders: Vec<u64> = fs::read_dir(dir)?
            .filter_map(|e| {
                e.ok()?
                    .file_name()
                    .to_str()?
                    .strip_prefix("seg-")?
                    .strip_suffix(".clog")?
                    .parse()
                    .ok()
            })
            .collect();
        orders.sort_unstable();
        Ok(orders)
    }

    #[test]
    fn eviction_dequeues_oldest_segments_in_order_and_unlinks_from_disk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Pool::create_image(dir.path().join("store.img"), 64 << 20, Limits::default())?
            .raw_store();
        let clog_dir = dir.path().join("clog");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        let mut digests = Vec::new();
        for order in 1..=12u64 {
            let batch = test_batch(order, 20 * 1024);
            digests.push((order, batch.batch_digest()));
            log.append(&batch)?;
            assert!(log.total_bytes() <= MIN_CATCHUP_BYTES);
        }

        let earliest = log.earliest_retained_order();
        assert!(earliest > 1 && log.last_order() == 12);
        assert_eq!(segment_orders_on_disk(&clog_dir)?[0], earliest);
        assert!(!clog_dir.join("seg-00000000000000000001.clog").exists());

        for &(order, digest) in &digests {
            assert_eq!(
                log.lookup_digest(order, order),
                (order >= earliest).then_some(digest)
            );
        }
        assert!(matches!(log.fetch(0, 16, 1 << 20), Err(Error::Conflict(_))));
        let slice = log.fetch(earliest - 1, 64, 1 << 20)?;
        assert_eq!(slice.earliest_retained_order, earliest);
        assert!(!slice.has_more);
        assert_eq!(
            slice
                .batches
                .iter()
                .map(|b| b.first_order())
                .collect::<Vec<_>>(),
            (earliest..=12).collect::<Vec<_>>()
        );

        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(
            (
                reopened.earliest_retained_order(),
                reopened.last_order(),
                reopened.total_bytes()
            ),
            (earliest, 12, log.total_bytes())
        );
        Ok(())
    }

    #[test]
    fn concurrent_fetch_during_eviction_preserves_state_and_never_corrupts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Pool::create_image(dir.path().join("store.img"), 64 << 20, Limits::default())?
            .raw_store();
        let clog_dir = dir.path().join("clog-concurrent");
        let log = Arc::new(CatchupLog::open(
            clog_dir.clone(),
            store.clone(),
            MIN_CATCHUP_BYTES,
        )?);
        for order in 1..=4u64 {
            log.append(&test_batch(order, 20 * 1024))?;
        }

        let target_order = 40u64;
        thread::scope(|scope| -> Result<()> {
            let w_log = Arc::clone(&log);
            let writer = scope.spawn(move || -> Result<()> {
                for order in 5..=target_order {
                    w_log.append(&test_batch(order, 20 * 1024))?;
                    assert!(w_log.total_bytes() <= MIN_CATCHUP_BYTES);
                }
                Ok(())
            });
            let readers: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn({
                        let r_log = Arc::clone(&log);
                        move || -> Result<()> {
                            let mut cursor = 0u64;
                            while cursor < target_order {
                                match r_log.fetch(cursor, 4, 256 * 1024) {
                                    Ok(slice) => {
                                        for b in &slice.batches {
                                            assert_eq!(b.first_order(), cursor + 1);
                                            cursor = b.last_order();
                                            let _ = r_log.lookup_digest(cursor, cursor);
                                        }
                                        if slice.batches.is_empty()
                                            && r_log.last_order() == target_order
                                        {
                                            break;
                                        }
                                    }
                                    Err(Error::Conflict(_)) => {
                                        cursor = r_log.earliest_retained_order().saturating_sub(1)
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                            Ok(())
                        }
                    })
                })
                .collect();
            writer.join().expect("catchup writer panicked")?;
            for r in readers {
                r.join().expect("catchup reader panicked")?;
            }
            Ok(())
        })?;

        assert!(log.last_order() == target_order && log.total_bytes() <= MIN_CATCHUP_BYTES);
        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(
            (reopened.last_order(), reopened.earliest_retained_order()),
            (target_order, log.earliest_retained_order())
        );
        Ok(())
    }

    #[test]
    fn tail_recovery_policy_enforces_strict_sealed_vs_torn_tail_truncation() -> Result<()> {
        use log::{TailRecoveryPolicy, recover_segment};
        use std::io::Write;

        assert_eq!(
            TailRecoveryPolicy::for_segment_position(0, 2),
            TailRecoveryPolicy::StrictSealed
        );
        assert_eq!(
            TailRecoveryPolicy::for_segment_position(1, 2),
            TailRecoveryPolicy::TruncateTornTail
        );

        let dir = tempfile::tempdir()?;
        let store = Pool::create_image(dir.path().join("store.img"), 64 << 20, Limits::default())?
            .raw_store();
        let clog_dir = dir.path().join("clog-tail");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;
        log.append(&test_batch(1, 1024))?;
        drop(log);

        let seg_path = clog_dir.join("seg-00000000000000000001.clog");
        let mut f = fs::OpenOptions::new().append(true).open(&seg_path)?;
        f.write_all(&[0xde, 0xad, 0xbe, 0xef])?;
        f.sync_data()?;
        drop(f);

        assert!(matches!(
            recover_segment(&seg_path, &store, TailRecoveryPolicy::StrictSealed),
            Err(Error::Corruption(_))
        ));

        let recovered = recover_segment(&seg_path, &store, TailRecoveryPolicy::TruncateTornTail)?;
        assert_eq!(recovered.frames.len(), 1);
        assert_eq!(recovered.first_order, 1);
        assert_eq!(recovered.last_order, 1);
        Ok(())
    }
}
