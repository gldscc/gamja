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

use codec::encode_frame_header;
use contracts::replication::{MAX_BATCH_BYTES, ReplicatedBatch, codec::encode_batch};
use log::{
    EncodedFrame, Inner, SegmentAppendTarget, append_frame_to_active_segment, ensure_dir,
    load_segments_from_dir,
};
use model::{ChunkId, Error, Result};
use parking_lot::Mutex;
use retention::{
    evict_excess_segments, segment_target_bytes, unlink_evicted_segments, validate_max_bytes,
};
use std::{path::PathBuf, sync::Arc};
use volume::Store;

/// Default maximum disk budget for the Tier 1 catch-up log (64 MiB).
pub const DEFAULT_MAX_CATCHUP_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const FRAME_MAGIC: &[u8; 8] = &model::binary::Magic::ReplicationCatchupFrame.as_8();
pub(super) const FRAME_HEADER_BYTES: usize = 8 + 8 + 8 + 8 + 32 + 4 + 32; // 100 bytes
pub(super) const MAX_FRAME_BODY_BYTES: usize = MAX_BATCH_BYTES + 256 * 1024;

/// Bounded durable segmented catch-up log backed by BLAKE3-sealed frames.
pub struct CatchupLog {
    dir: PathBuf,
    store: Arc<Store>,
    max_bytes: u64,
    segment_target_bytes: u64,
    inner: Mutex<Inner>,
}

impl CatchupLog {
    /// Leader-side `FetchLog` rejection: the requested cursor was already pruned from the
    /// retained catch-up log. Byte-identical wire marker.
    pub const CURSOR_PRUNED: &'static str = "predates earliest retained order";
    /// Follower-side catch-up rejection: the follower's durable order lags behind the leader's
    /// earliest retained order, so log catch-up cannot close the gap. Byte-identical marker.
    pub const FOLLOWER_LAGS_RETAINED: &'static str = "lags behind leader earliest retained order";

    pub(crate) fn cursor_pruned_error(after_order: u64, earliest_retained_order: u64) -> Error {
        Error::Conflict(
            format!(
                "FetchLog cursor {after_order} {} {earliest_retained_order}",
                Self::CURSOR_PRUNED
            )
            .into(),
        )
    }

    pub(crate) fn follower_lags_retained_error(
        durable_order: u64,
        earliest_retained_order: u64,
    ) -> Error {
        Error::Conflict(
            format!(
                "follower durable order {durable_order} {} {earliest_retained_order}",
                Self::FOLLOWER_LAGS_RETAINED
            )
            .into(),
        )
    }

    /// Returns `true` when `error` is the leader's pruned-cursor `FetchLog` rejection.
    pub fn is_cursor_pruned(error: &Error) -> bool {
        matches!(error, Error::Conflict(m) if m.contains(Self::CURSOR_PRUNED))
    }

    /// Returns `true` when `error` is the follower's lags-behind-retained-log rejection.
    pub fn is_follower_lags_retained(error: &Error) -> bool {
        matches!(error, Error::Conflict(m) if m.contains(Self::FOLLOWER_LAGS_RETAINED))
    }

    /// Returns `true` when log catch-up cannot close the gap because the leader's
    /// retained catch-up log has pruned past the follower's durable order (either
    /// rejected by the leader on `FetchLog` or detected by the follower).
    pub fn is_log_gap_pruned(error: &Error) -> bool {
        Self::is_cursor_pruned(error) || Self::is_follower_lags_retained(error)
    }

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
        self.inner.lock().earliest_retained_order
    }

    pub fn last_order(&self) -> u64 {
        self.inner.lock().last_order
    }

    pub fn total_bytes(&self) -> u64 {
        self.inner.lock().total_bytes
    }

    /// Look up the recorded `batch_digest` for an exact `[first_order..=last_order]` batch.
    pub fn lookup_digest(&self, first_order: u64, last_order: u64) -> Option<ChunkId> {
        let guard = self.inner.lock();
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
                "encoded replicated batch exceeds catchup frame bound".into(),
            ));
        }
        let frame_len = FRAME_HEADER_BYTES + body.len();
        let _memory = self.store.reserve_memory(frame_len)?;
        let header = encode_frame_header(first_order, last_order, batch.term, digest, &body)?;

        let mut inner = self.inner.lock();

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
            return Err(Error::Conflict(
                format!(
                    "catchup log gap: expected order {}, got {first_order}",
                    inner.last_order + 1
                )
                .into(),
            ));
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

    #[test]
    fn pruned_sentinels_keep_their_wire_text_and_classify_apart() {
        let cursor = CatchupLog::cursor_pruned_error(3, 10);
        assert_eq!(
            cursor.message(),
            Some("FetchLog cursor 3 predates earliest retained order 10")
        );
        let lag = CatchupLog::follower_lags_retained_error(4, 11);
        assert_eq!(
            lag.message(),
            Some("follower durable order 4 lags behind leader earliest retained order 11")
        );
        assert!(
            CatchupLog::is_cursor_pruned(&cursor)
                && !CatchupLog::is_follower_lags_retained(&cursor)
                && CatchupLog::is_log_gap_pruned(&cursor)
        );
        assert!(
            CatchupLog::is_follower_lags_retained(&lag)
                && !CatchupLog::is_cursor_pruned(&lag)
                && CatchupLog::is_log_gap_pruned(&lag)
        );
        assert!(!CatchupLog::is_follower_lags_retained(
            &Error::InvalidArgument(CatchupLog::FOLLOWER_LAGS_RETAINED.into())
        ));
        assert!(!CatchupLog::is_log_gap_pruned(&Error::InvalidArgument(
            CatchupLog::CURSOR_PRUNED.into()
        )));
    }
    use crate::test_support::{create_store, dummy_batch, grp_id};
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
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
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
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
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
        use log::recover_segment;
        use model::binary::frame::TailPolicy;
        use std::io::Write;

        assert_eq!(TailPolicy::for_segment_position(0, 2), TailPolicy::Strict);
        assert_eq!(TailPolicy::for_segment_position(1, 2), TailPolicy::Truncate);

        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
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
            recover_segment(&seg_path, &store, TailPolicy::Strict),
            Err(Error::Corruption(_))
        ));

        let recovered = recover_segment(&seg_path, &store, TailPolicy::Truncate)?;
        assert_eq!(recovered.frames.len(), 1);
        assert_eq!(recovered.first_order, 1);
        assert_eq!(recovered.last_order, 1);
        Ok(())
    }
}
