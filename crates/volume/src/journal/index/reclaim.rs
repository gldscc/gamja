//! Reclaim closed page-index segments after proving reachability from a checkpoint.
use super::{Extent, Index, PAGE_BYTES, corrupt};
use crate::{Error, Result, SEGMENT_BYTES};

const MAX_RESIDENT: usize = 4;
const SCAN_BATCH: usize = 32;

impl Index {
    /// Test the physical rollover for a payload about to be appended.
    pub fn rolls_payload_segment(&self, bytes: usize) -> Result<bool> {
        if !self.shard.is_segmented() {
            return Ok(false);
        }
        let tail = self.shard.committed_payload_tail();
        let offset = self.shard.payload_start(tail, bytes as u64)?;
        Ok(offset / SEGMENT_BYTES != (tail - 1) / SEGMENT_BYTES)
    }

    /// Count the payload files within the sector index's existing 256 MiB limit.
    pub fn page_payload_segments_full(&self) -> Result<bool> {
        Ok(self
            .resident_page_segments()?
            .is_some_and(|(_, count)| count == MAX_RESIDENT))
    }

    fn resident_page_segments(&self) -> Result<Option<([u64; MAX_RESIDENT], usize)>> {
        let Some(segments) = &self.shard.segments else {
            return Ok(None);
        };
        let mut ids = [0; MAX_RESIDENT];
        let mut count = 0;
        segments.visit_files(|address, path| {
            if std::fs::metadata(path)?.len() > SEGMENT_BYTES {
                return Err(corrupt("oversized sector payload segment"));
            }
            let slot = ids.get_mut(count).ok_or_else(|| {
                Error::ResourceExhausted("sector payload exceeds resident segment limit".into())
            })?;
            *slot = address.segment;
            count += 1;
            Ok(())
        })?;
        Ok(Some((ids, count)))
    }

    /// The caller must exclude detached extent readers. The sole native sector owner
    /// keeps the index under its request gate and never returns extents to callers.
    /// No data is relocated. Segments with current extents or an open tail are kept.
    pub fn reclaim_empty_page_segments(&self) -> Result<u64> {
        let _checkpoint = self
            .shard
            .checkpointer
            .try_lock()
            .map_err(|_| Error::ResourceExhausted("shard checkpoint is busy".into()))?;
        let _writer = self.shard.lock_writer()?;
        let Some((ids, count)) = self.resident_page_segments()? else {
            return Err(Error::InvalidArgument(
                "sector reclamation needs a segmented journal",
            ));
        };
        if self.pending_approvals()? != 0 {
            return Err(Error::Conflict(
                "sector reclamation requires a complete checkpoint".into(),
            ));
        }
        let tail = self.shard.committed_payload_tail();
        let closed_before = tail / SEGMENT_BYTES;
        let mut live = [false; MAX_RESIDENT];
        let base = self.shard.store.snapshot()?;
        let _memory = self
            .shard
            .store
            .reserve_memory(self.prefix.len() + super::live::KEY_BYTES)?;
        let mut after = self.prefix.to_vec();
        'scan: loop {
            let page = base.scan(Some(&after), SCAN_BATCH)?;
            for (key, value) in &page.entries {
                if !key.starts_with(&self.prefix) {
                    break 'scan;
                }
                if key.len() > self.prefix.len() + super::live::KEY_BYTES {
                    return Err(corrupt("sector checkpoint key exceeds its bound"));
                }
                if value.len() == PAGE_BYTES {
                    continue;
                }
                let extent = Extent::decode(value)?;
                if extent.bytes() != PAGE_BYTES as u64 {
                    return Err(corrupt("sector index references a non-page extent"));
                }
                let address = self.shard.segment_address(extent, 0, PAGE_BYTES)?;
                let at = ids[..count]
                    .iter()
                    .position(|&id| id == address.segment)
                    .ok_or_else(|| corrupt("sector index references a missing segment"))?;
                live[at] = true;
            }
            if page.entries.len() < SCAN_BATCH {
                break;
            }
            after.clear();
            after.extend_from_slice(&page.entries.last().unwrap().0);
        }
        drop(base);
        let segments = self.shard.segments.as_ref().unwrap();
        segments.reclaim(&mut |address| {
            Ok(address.segment >= closed_before
                || ids[..count]
                    .iter()
                    .zip(live)
                    .any(|(&id, marked)| id == address.segment && marked))
        })
    }
}
