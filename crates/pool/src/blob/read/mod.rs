#[cfg(test)]
use super::format::Stage;
use super::{
    Active, NativeBlob, READ_BYTES,
    format::{Block, ManifestId},
    keys,
};
use model::{ChunkId, Error, PreparedReceipt, Result};
use std::{borrow::Borrow, io::Write, sync::atomic::Ordering};
use volume::{Snapshot, budget::MemoryLease};

mod checkpoint;
mod frames;
mod manifest;
mod owned;
mod session;

#[cfg(test)]
mod frame_tests;

pub(super) use frames::FrameCounters;
pub use frames::NativeFrameStats;
use frames::check_frame_capacity;
pub use manifest::{ManifestChunk, ManifestCursor};
use manifest::{WholeDigest, manifest_id_from, stage_from};
pub(crate) use manifest::{manifest_id, stage};

fn copy_scratch_bytes(logical: u64) -> usize {
    // A RAW copy needs one input buffer. Account for old and new capacities
    // during growth, plus the allocation bookkeeping.
    let maximum = logical.min(model::cdc::MAX_BYTES as u64) as usize;
    2 * maximum.next_power_of_two() + 4096
}

fn range_end(receipt: &PreparedReceipt, offset: u64, length: u64) -> Result<u64> {
    offset
        .checked_add(length)
        .filter(|end| *end <= receipt.logical_bytes)
        .ok_or(Error::InvalidArgument("invalid native Blob range".into()))
}

impl NativeBlob {
    pub fn manifest(&self, receipt: &PreparedReceipt) -> Result<ManifestCursor> {
        self.manifest_from(receipt, 0)
    }

    fn check_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        if !snapshot.belongs_to(self.store()) {
            return Err(Error::InvalidArgument(
                "Blob snapshot belongs to another native owner".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.copy_range_with(
            receipt,
            offset,
            length,
            output,
            |bytes| self.store().reserve_memory(bytes),
            || self.manifest_from(receipt, offset),
        )
    }

    pub(crate) fn read_range_at(
        &self,
        snapshot: &Snapshot,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.check_snapshot(snapshot)?;
        self.copy_range_with(
            receipt,
            offset,
            length,
            output,
            // A pinned copy can grow scratch when it first observes a Zstd chunk.
            |_| snapshot.reserve_memory(copy_scratch_bytes(receipt.logical_bytes)),
            || self.manifest_borrowed(snapshot, receipt, offset),
        )
    }

    fn copy_range_with<S: Borrow<Snapshot>>(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        reserve: impl FnOnce(usize) -> Result<MemoryLease>,
        manifest: impl FnOnce() -> Result<ManifestCursor<S>>,
    ) -> Result<()> {
        let end = range_end(receipt, offset, length)?;
        // NFS overlay blocks use the synchronous range path. Large generic
        // ranges keep their pre-admitted decoder budget through the copy.
        let bytes = if receipt.logical_bytes <= filesystem::BLOCK_BYTES as u64 {
            copy_scratch_bytes(receipt.logical_bytes)
        } else {
            READ_BYTES
        };
        let memory = reserve(bytes)?;
        let cursor = manifest()?;
        self.copy_cursor(cursor, offset, end, memory, output)
    }

    fn copy_cursor(
        &self,
        mut cursor: ManifestCursor<impl Borrow<Snapshot>>,
        offset: u64,
        end: u64,
        _memory: MemoryLease,
        output: &mut dyn Write,
    ) -> Result<()> {
        let receipt = cursor.receipt.clone();
        if offset == end {
            return Ok(());
        }
        let whole = offset == 0 && end == receipt.logical_bytes;
        let mut digest = whole.then(|| WholeDigest::new(cursor.expected_chunks));
        let mut position = offset;
        while position < end {
            let (entry, ptr) = cursor
                .next_extent()?
                .ok_or_else(|| Error::corruption("native Manifest ended before requested range"))?;
            let chunk_end = entry.logical_offset + u64::from(entry.logical_bytes);
            if chunk_end <= offset {
                continue;
            }
            if entry.logical_offset > position {
                return Err(Error::corruption("native Manifest has a range gap"));
            }
            let ptr = ptr.ok_or_else(|| Error::corruption("Manifest block lacks ExtentPtr"))?;
            if ptr.raw_len != entry.logical_bytes {
                return Err(Error::corruption("Manifest and slab extent lengths differ"));
            }
            if u64::from(ptr.raw_len) > receipt.logical_bytes {
                return Err(Error::corruption("native chunk exceeds object length"));
            }
            let raw = self.inner.slab.get_extent(&ptr)?;
            if raw.len() != ptr.raw_len as usize {
                return Err(Error::corruption("slab extent byte length mismatch"));
            }
            if let Some(digest) = &mut digest {
                digest.observe(&raw, ChunkId(ptr.content_id.0));
            }
            let to = chunk_end.min(end);
            output.write_all(
                &raw[(position - entry.logical_offset) as usize
                    ..(to - entry.logical_offset) as usize],
            )?;
            position = to;
        }
        if let Some(digest) = digest {
            digest.finish(&mut cursor)?;
        }
        Ok(())
    }

    pub fn visit_receipt(
        &self,
        receipt: &PreparedReceipt,
        mut visitor: impl FnMut(contracts::slab::ExtentPtr) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.manifest(receipt)?;
        while let Some((_, ptr)) = cursor.next_extent()? {
            let ptr = ptr.ok_or_else(|| Error::corruption("Manifest block lacks ExtentPtr"))?;
            visitor(ptr)?;
        }
        Ok(())
    }
}
